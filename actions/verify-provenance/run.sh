#!/usr/bin/env bash
# Main runner for actions/verify-provenance.
# Reads inputs exclusively from environment variables so it can be exercised
# both inside GitHub Actions and locally on Linux:
#
#   ORD_BIN                  path to the compiled `ord` binary
#   INPUT_REVSET             revset expression (defaults to `<GITHUB_BASE_REF>..@` on PRs)
#   INPUT_REPO               repository directory (default `.`)
#   INPUT_REQUIRE_TRUSTED    true | false (default `true`)
#   INPUT_FAIL_ON_REVOKED    true | false (default `false`)
#   INPUT_LOCAL_TRUST_ONLY   true | false (default `true`)
#   INPUT_JSON               true | false (default `false`)
#   INPUT_CACHE              true | false (default `true`)
#   INPUT_BUILD_FROM_SOURCE  true | false (default `false`)
#   INPUT_BUILD_PROFILE      release | release-dist (default `release`)
#   INPUT_VERIFY_ATTESTATION true | false (default `true`)
#   GITHUB_WORKSPACE         workspace root for resolving relative repo paths
#   GITHUB_BASE_REF          base branch name on pull_request events
#   GITHUB_OUTPUT            output file for status and result-json
#   GITHUB_STEP_SUMMARY      optional step summary markdown file
set -euo pipefail

if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then
    if [ "${ORD_VERIFY_PROVENANCE_REEXEC:-0}" != 1 ]; then
        for _bash_candidate in /opt/homebrew/bin/bash /usr/local/bin/bash; do
            if [ -x "$_bash_candidate" ]; then
                _bash_major="$("$_bash_candidate" -c 'printf "%s" "${BASH_VERSINFO[0]:-0}"' 2>/dev/null || echo 0)"
                case "$_bash_major" in
                '' | *[!0-9]*) _bash_major=0 ;;
                esac
                if [ "$_bash_major" -ge 4 ]; then
                    exec env ORD_VERIFY_PROVENANCE_REEXEC=1 "$_bash_candidate" "$0" "$@"
                fi
            fi
        done
    fi
    printf '::error::actions/verify-provenance requires Bash 4.0 or newer (found %s)\n' "${BASH_VERSION:-unknown}" >&2
    exit 1
fi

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

revset="${INPUT_REVSET-}"
repo_path="${INPUT_REPO:-.}"
require_trusted="${INPUT_REQUIRE_TRUSTED:-true}"
fail_on_revoked="${INPUT_FAIL_ON_REVOKED:-false}"
local_trust_only="${INPUT_LOCAL_TRUST_ONLY:-true}"
json_mode="${INPUT_JSON:-false}"
cache_mode="${INPUT_CACHE:-true}"
build_from_source="${INPUT_BUILD_FROM_SOURCE:-false}"
build_profile="${INPUT_BUILD_PROFILE:-release}"
verify_attestation="${INPUT_VERIFY_ATTESTATION:-true}"

case "$require_trusted" in true | false) ;; *) fail "require-trusted must be true or false, not '$require_trusted'" ;; esac
case "$fail_on_revoked" in true | false) ;; *) fail "fail-on-revoked must be true or false, not '$fail_on_revoked'" ;; esac
case "$local_trust_only" in true | false) ;; *) fail "local-trust-only must be true or false, not '$local_trust_only'" ;; esac
case "$json_mode" in true | false) ;; *) fail "json must be true or false, not '$json_mode'" ;; esac
case "$cache_mode" in true | false) ;; *) fail "cache must be true or false, not '$cache_mode'" ;; esac
case "$build_from_source" in true | false) ;; *) fail "build-from-source must be true or false, not '$build_from_source'" ;; esac
case "$build_profile" in release | release-dist) ;; *) fail "build-profile must be release or release-dist, not '$build_profile'" ;; esac
case "$verify_attestation" in true | false) ;; *) fail "verify-attestation must be true or false, not '$verify_attestation'" ;; esac

revset="${revset#"${revset%%[![:space:]]*}"}"
revset="${revset%"${revset##*[![:space:]]}"}"
if [ -z "$revset" ]; then
    if [ -n "${GITHUB_BASE_REF-}" ]; then
        revset="${GITHUB_BASE_REF}..@"
    else
        fail "revset input is empty and GITHUB_BASE_REF is not set"
    fi
fi

cd "${GITHUB_WORKSPACE:-.}"

if [ ! -d "$repo_path" ]; then
    fail "repo path does not exist or is not a directory: '$repo_path'"
fi

command -v jq >/dev/null 2>&1 || fail "required tool 'jq' is not executable on PATH: install jq before running this action"

if [ "$validate_only" = true ]; then
    exit 0
fi

bin="${ORD_BIN:?ORD_BIN is not set}"
[ -x "$bin" ] || fail "ord binary is not executable: $bin"

tmp_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/ord-verify-provenance.XXXXXX")"
cleanup() {
    rm -rf -- "$tmp_dir"
}
trap cleanup EXIT

cmd_args=(provenance --format json)
[ "$require_trusted" = true ] && cmd_args+=(--require-trusted)
[ "$fail_on_revoked" = true ] && cmd_args+=(--fail-on-revoked)
[ "$local_trust_only" = true ] && cmd_args+=(--local-trust-only)

out_file="$tmp_dir/stdout.txt"
err_file="$tmp_dir/stderr.txt"
rc=0
(
    cd "$repo_path"
    "$bin" "${cmd_args[@]}" -- "$revset"
) >"$out_file" 2>"$err_file" || rc=$?

status="error"
result_json=""

if [ "$rc" -eq 0 ] && jq -e '.ok == true' "$out_file" >/dev/null 2>&1; then
    status="verified"
    result_json="$(jq -c '.' "$out_file")"
else
    err_json_line="$(tail -n 1 "$err_file" 2>/dev/null || true)"
    if jq -e '.ok == false and (.error.kind | type == "string")' "$err_file" >/dev/null 2>&1; then
        err_kind="$(jq -r '.error.kind' "$err_file")"
        result_json="$(jq -c '.' "$err_file")"
    elif [ -n "$err_json_line" ] && printf '%s\n' "$err_json_line" | jq -e '.ok == false and (.error.kind | type == "string")' >/dev/null 2>&1; then
        err_kind="$(printf '%s\n' "$err_json_line" | jq -r '.error.kind')"
        result_json="$(printf '%s\n' "$err_json_line" | jq -c '.')"
    else
        err_kind=""
    fi

    if [ -n "$err_kind" ]; then
        case "$err_kind" in
        revoked_signer) status="revoked" ;;
        untrusted_signer) status="untrusted" ;;
        verification_failed) status="verification_failed" ;;
        *) status="error" ;;
        esac
    else
        combined_err="$(cat "$err_file" "$out_file")"
        result_json="$(jq -cn \
            --arg revset "$revset" \
            --arg status "$status" \
            --argjson exit_code "$rc" \
            --arg error "$combined_err" \
            '{ok: false, revset: $revset, status: $status, exit_code: $exit_code, error: $error}')"
    fi
fi

if [ "$json_mode" = true ]; then
    printf '%s\n' "$result_json"
    if [ "$rc" -eq 0 ] && [ -s "$err_file" ]; then
        cat "$err_file" >&2
    fi
else
    if [ "$rc" -eq 0 ]; then
        total_revs="$(jq -r '.data.summary.total_revisions // 0' "$out_file")"
        human_signers="$(jq -r '.data.summary.human_signers // 0' "$out_file")"
        agent_runs="$(jq -r '.data.summary.agent_runs // 0' "$out_file")"
        printf 'verified provenance for %s (%s revision(s), %s human signer(s), %s agent run(s))\n' \
            "$(escape_cmd_data "$revset")" "$total_revs" "$human_signers" "$agent_runs"
    else
        err_msg="$(printf '%s' "$result_json" | jq -r '.error.message // .error // "provenance verification failed"' 2>/dev/null || echo "provenance verification failed")"
        printf '::error::%s\n' "$(escape_cmd_data "provenance verification $status (exit $rc) for $revset: $err_msg")" >&2
    fi
fi

if [ -n "${GITHUB_OUTPUT-}" ]; then
    rand_hex="$(od -An -N16 -tx1 /dev/urandom)"
    rand_hex="${rand_hex//[[:space:]]/}"
    [ "${#rand_hex}" -eq 32 ] || fail "could not generate output delimiter"
    delim="ORD_${rand_hex}"
    {
        echo "status=$status"
        printf 'result-json<<%s\n' "$delim"
        printf '%s\n' "$result_json"
        printf '%s\n' "$delim"
    } >> "$GITHUB_OUTPUT"
fi

if [ -n "${GITHUB_STEP_SUMMARY-}" ]; then
    {
        echo "### Ordinality offline provenance verification"
        echo ""
        echo "| Revset | Status | Exit code |"
        echo "| --- | --- | --- |"
        echo "| $(format_markdown_code_cell "$revset") | **$status** | \`$rc\` |"
    } >> "$GITHUB_STEP_SUMMARY"
fi

exit "$rc"
