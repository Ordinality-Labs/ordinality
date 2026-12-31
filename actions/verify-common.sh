# Shared Bash 3.2-compatible helpers for actions/verify-proof and
# actions/verify-provenance.
#
# Both runners source this file before checking for Bash 4.0+, so every
# construct here must parse cleanly under macOS /bin/bash (Bash 3.2) with
# `set -euo pipefail`.

ensure_bash4() {
    local reexec_var="$1"
    local action_label="$2"
    local script_path="$3"
    shift 3

    if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then
        if [ "${!reexec_var:-0}" != 1 ]; then
            local _bash_candidate _bash_major
            for _bash_candidate in /opt/homebrew/bin/bash /usr/local/bin/bash; do
                if [ -x "$_bash_candidate" ]; then
                    _bash_major="$("$_bash_candidate" -c 'printf "%s" "${BASH_VERSINFO[0]:-0}"' 2>/dev/null || echo 0)"
                    case "$_bash_major" in
                    '' | *[!0-9]*) _bash_major=0 ;;
                    esac
                    if [ "$_bash_major" -ge 4 ]; then
                        exec env "${reexec_var}=1" "$_bash_candidate" "$script_path" ${@+"$@"}
                    fi
                fi
            done
        fi
        printf '::error::%s requires Bash 4.0 or newer (found %s)\n' "$action_label" "${BASH_VERSION:-unknown}" >&2
        exit 1
    fi
}

escape_cmd_data() {
    local s="$1"
    local cr=$'\r'
    local lf=$'\n'
    s="${s//%/%25}"
    s="${s//$cr/%0D}"
    s="${s//$lf/%0A}"
    printf '%s' "$s"
}

format_markdown_code_cell() {
    local s="$1"
    local cr=$'\r'
    local lf=$'\n'
    s="${s//$cr/ }"
    s="${s//$lf/ }"
    s="${s//|/\\|}"
    local fence='`'
    while [[ "$s" == *"$fence"* ]]; do
        fence+='`'
    done
    if [[ "$s" == '`'* || "$s" == *'`' || "$s" == ' '* || "$s" == *' ' ]]; then
        printf '%s %s %s' "$fence" "$s" "$fence"
    else
        printf '%s%s%s' "$fence" "$s" "$fence"
    fi
}

fail() {
    printf '::error::%s\n' "$(escape_cmd_data "$*")" >&2
    exit 1
}

parse_validate_only_args() {
    validate_only=false
    case "${1-}" in
    "") ;;
    --validate-only)
        [ "$#" -eq 1 ] || fail "unexpected arguments: $*"
        validate_only=true
        ;;
    *)
        fail "unknown option: $1"
        ;;
    esac
}

validate_common_inputs() {
    json_mode="${INPUT_JSON:-false}"
    cache_mode="${INPUT_CACHE:-true}"
    build_from_source="${INPUT_BUILD_FROM_SOURCE:-false}"
    build_profile="${INPUT_BUILD_PROFILE:-release}"
    verify_attestation="${INPUT_VERIFY_ATTESTATION:-true}"

    case "$json_mode" in true | false) ;; *) fail "json must be true or false, not '$json_mode'" ;; esac
    case "$cache_mode" in true | false) ;; *) fail "cache must be true or false, not '$cache_mode'" ;; esac
    case "$build_from_source" in true | false) ;; *) fail "build-from-source must be true or false, not '$build_from_source'" ;; esac
    case "$build_profile" in release | release-dist) ;; *) fail "build-profile must be release or release-dist, not '$build_profile'" ;; esac
    case "$verify_attestation" in true | false) ;; *) fail "verify-attestation must be true or false, not '$verify_attestation'" ;; esac
}

require_jq() {
    command -v jq >/dev/null 2>&1 || fail "required tool 'jq' is not executable on PATH: install jq before running this action"
}

resolve_ord_bin() {
    local candidate="${ORD_BIN:?ORD_BIN is not set}"
    [ -x "$candidate" ] || fail "ord binary is not executable: $candidate"
    printf '%s' "$candidate"
}

generate_github_output_delimiter() {
    local rand_hex
    rand_hex="$(od -An -N16 -tx1 /dev/urandom)"
    rand_hex="${rand_hex//[[:space:]]/}"
    [ "${#rand_hex}" -eq 32 ] || fail "could not generate output delimiter"
    printf 'ORD_%s' "$rand_hex"
}
