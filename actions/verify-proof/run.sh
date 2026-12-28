#!/usr/bin/env bash
# Main runner for actions/verify-proof.
# Reads inputs exclusively from environment variables so it can be exercised
# both inside GitHub Actions and locally on Linux:
#
#   ORD_BIN                     path to the compiled `ord` binary
#   INPUT_FILES                 glob patterns or paths of `.ocp` files, one per line
#   INPUT_REPO                  optional read-only repo path (`--repo`)
#   INPUT_TRUST_ANCHORS         optional newline-separated signer trust-anchor files/dirs (`--trust-anchors`)
#   INPUT_OBJECT_ROOTS          optional newline-separated object roots (`--object-root`)
#   INPUT_WITNESS_TRUST_ANCHORS optional pinned witness trust anchors file
#   INPUT_EVALUATION_TIME       optional logical evaluation time in milliseconds
#   INPUT_JSON                  true | false
#   INPUT_CACHE                 true | false
#   GITHUB_WORKSPACE            workspace root for resolving relative patterns
#   GITHUB_OUTPUT               output file for status, verified-count, results-json
#   GITHUB_STEP_SUMMARY         optional step summary markdown file
set -euo pipefail

# Bash 4.0+ is required for `globstar` and associative arrays (`declare -A`).
# On macOS `/bin/bash` is 3.2; re-exec with a Bash 4+ binary if available.
if [ "${BASH_VERSINFO[0]:-0}" -lt 4 ]; then
    if [ "${ORD_VERIFY_PROOF_REEXEC:-0}" != 1 ]; then
        for _bash_candidate in /opt/homebrew/bin/bash /usr/local/bin/bash; do
            if [ -x "$_bash_candidate" ]; then
                _bash_major="$("$_bash_candidate" -c 'printf "%s" "${BASH_VERSINFO[0]:-0}"' 2>/dev/null || echo 0)"
                case "$_bash_major" in
                '' | *[!0-9]*) _bash_major=0 ;;
                esac
                if [ "$_bash_major" -ge 4 ]; then
                    exec env ORD_VERIFY_PROOF_REEXEC=1 "$_bash_candidate" "$0" "$@"
                fi
            fi
        done
    fi
    printf '::error::actions/verify-proof requires Bash 4.0 or newer (found %s)\n' "${BASH_VERSION:-unknown}" >&2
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

escape_cmd_property() {
    local s="$1"
    local cr=$'\r'
    local lf=$'\n'
    s="${s//%/%25}"
    s="${s//$cr/%0D}"
    s="${s//$lf/%0A}"
    s="${s//:/%3A}"
    s="${s//,/%2C}"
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

json_mode="${INPUT_JSON:-false}"
cache_mode="${INPUT_CACHE:-true}"
build_from_source="${INPUT_BUILD_FROM_SOURCE:-false}"
build_profile="${INPUT_BUILD_PROFILE:-release-dist}"
verify_attestation="${INPUT_VERIFY_ATTESTATION:-true}"
repo_path="${INPUT_REPO-}"
trust_anchors_raw="${INPUT_TRUST_ANCHORS-}"
object_roots_raw="${INPUT_OBJECT_ROOTS-}"
witness_trust_anchors="${INPUT_WITNESS_TRUST_ANCHORS-}"
evaluation_time="${INPUT_EVALUATION_TIME-}"

case "$json_mode" in true | false) ;; *) fail "json must be true or false, not '$json_mode'" ;; esac
case "$cache_mode" in true | false) ;; *) fail "cache must be true or false, not '$cache_mode'" ;; esac
case "$build_from_source" in true | false) ;; *) fail "build-from-source must be true or false, not '$build_from_source'" ;; esac
case "$build_profile" in release-dist | release) ;; *) fail "build-profile must be release-dist or release, not '$build_profile'" ;; esac
case "$verify_attestation" in true | false) ;; *) fail "verify-attestation must be true or false, not '$verify_attestation'" ;; esac

if [ -n "$evaluation_time" ]; then
    case "$evaluation_time" in
    *[!0-9]*)
        fail "evaluation-time must be an unsigned integer in milliseconds, not '$evaluation_time'"
        ;;
    esac
fi

cd "${GITHUB_WORKSPACE:-.}"

if [ -n "$repo_path" ] && [ ! -d "$repo_path" ]; then
    fail "repo path does not exist or is not a directory: '$repo_path'"
fi

trust_anchors=()
if [ -n "$trust_anchors_raw" ]; then
    while IFS= read -r anchor_entry || [ -n "$anchor_entry" ]; do
        anchor_entry="${anchor_entry#"${anchor_entry%%[![:space:]]*}"}"
        anchor_entry="${anchor_entry%"${anchor_entry##*[![:space:]]}"}"
        [ -n "$anchor_entry" ] || continue
        [ ! -L "$anchor_entry" ] || fail "trust-anchors path must not be a symlink: '$anchor_entry'"
        if [ ! -f "$anchor_entry" ] && [ ! -d "$anchor_entry" ]; then
            fail "trust-anchors path does not exist or is neither a regular file nor a directory: '$anchor_entry'"
        fi
        trust_anchors+=("$anchor_entry")
    done <<< "$trust_anchors_raw"
fi

if [ "${#trust_anchors[@]}" -eq 0 ] && [ -z "$repo_path" ]; then
    fail "at least one of trust-anchors or repo must be configured"
fi

object_roots=()
if [ -n "$object_roots_raw" ]; then
    while IFS= read -r root_entry || [ -n "$root_entry" ]; do
        root_entry="${root_entry#"${root_entry%%[![:space:]]*}"}"
        root_entry="${root_entry%"${root_entry##*[![:space:]]}"}"
        [ -n "$root_entry" ] || continue
        [ -d "$root_entry" ] || fail "object-root path does not exist or is not a directory: '$root_entry'"
        object_roots+=("$root_entry")
    done <<< "$object_roots_raw"
fi

if [ -n "$witness_trust_anchors" ] && [ ! -f "$witness_trust_anchors" ]; then
    fail "witness-trust-anchors path does not exist or is not a regular file: '$witness_trust_anchors'"
fi

# Expand patterns: regular files only, deduplicated, failing if any pattern
# matches nothing or if no files are provided.
shopt -s nullglob globstar
files=()
declare -A seen=()
declare -A parent_cache=()
while IFS= read -r pattern || [ -n "$pattern" ]; do
    pattern="${pattern#"${pattern%%[![:space:]]*}"}"
    pattern="${pattern%"${pattern##*[![:space:]]}"}"
    [ -n "$pattern" ] || continue
    matched=0
    IFS=
    # shellcheck disable=SC2206
    expanded=($pattern)
    unset IFS
    for f in "${expanded[@]}"; do
        if [ -f "$f" ]; then
            matched=1
            if [[ "$f" == */* ]]; then
                parent="${f%/*}"
                [ -n "$parent" ] || parent="/"
                base="${f##*/}"
            else
                parent="."
                base="$f"
            fi
            if [ -z "${parent_cache[$parent]+x}" ]; then
                parent_cache[$parent]="$(cd -P -- "$parent" && pwd -P)"
            fi
            canonical_parent="${parent_cache[$parent]}"
            dedupe_key="${canonical_parent%/}/$base"
            if [ -z "${seen[$dedupe_key]+x}" ]; then
                seen[$dedupe_key]=1
                files+=("$f")
            fi
        fi
    done
    [ "$matched" = 1 ] || fail "the pattern '$pattern' matches no regular file"
done <<< "${INPUT_FILES-}"
[ "${#files[@]}" -gt 0 ] || fail "the files input is empty"

command -v jq >/dev/null 2>&1 || fail "required tool 'jq' is not executable on PATH: install jq before running this action"

if [ "$validate_only" = true ]; then
    exit 0
fi

bin="${ORD_BIN:?ORD_BIN is not set}"
[ -x "$bin" ] || fail "ord binary is not executable: $bin"

tmp_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/ord-verify-proof.XXXXXX")"
cleanup() {
    rm -rf -- "$tmp_dir"
}
trap cleanup EXIT

base_args=(proof verify --json)
[ -n "$repo_path" ] && base_args+=("--repo=$repo_path")
for anchor_entry in "${trust_anchors[@]}"; do
    base_args+=("--trust-anchors=$anchor_entry")
done
for root_entry in "${object_roots[@]}"; do
    base_args+=("--object-root=$root_entry")
done
[ -n "$witness_trust_anchors" ] && base_args+=("--witness-trust-anchors=$witness_trust_anchors")
[ -n "$evaluation_time" ] && base_args+=("--evaluation-time=$evaluation_time")

results_ndjson="$tmp_dir/results.ndjson"
: > "$results_ndjson"

verified_count=0
first_failure_rc=0
has_refused=false
has_incomplete=false
has_error=false

summary_rows=()

for f in "${files[@]}"; do
    out_file="$tmp_dir/stdout.txt"
    err_file="$tmp_dir/stderr.txt"
    rc=0
    # Explicitly opt into the documented ORD_LEGACY_PROOF_JSON=1 compatibility
    # mode (docs/m2/README.md, docs/m5/verifier-contract.md) so results-json
    # preserves the direct pqvcs/proof-*-/v1 stdout schemas for action callers.
    # Exit code 3 still signals ProofVerdict::Incomplete in this mode.
    ORD_LEGACY_PROOF_JSON=1 "$bin" "${base_args[@]}" -- "$f" >"$out_file" 2>"$err_file" || rc=$?

    file_status="error"
    case "$rc" in
    0)
        file_status="accepted"
        verified_count=$((verified_count + 1))
        ;;
    1)
        if jq -e '.schema == "pqvcs/proof-refusal/v1"' "$out_file" >/dev/null 2>&1; then
            file_status="refused"
            has_refused=true
        else
            file_status="error"
            has_error=true
        fi
        ;;
    3)
        if jq -e '.schema == "pqvcs/proof-incomplete/v1"' "$out_file" >/dev/null 2>&1; then
            file_status="incomplete"
            has_incomplete=true
        else
            file_status="error"
            has_error=true
        fi
        ;;
    *)
        file_status="error"
        has_error=true
        ;;
    esac

    if [ "$rc" -ne 0 ] && [ "$first_failure_rc" -eq 0 ]; then
        first_failure_rc="$rc"
    fi

    if jq -e . "$out_file" >/dev/null 2>&1; then
        err_text="$(cat "$err_file")"
        jq -cn \
            --arg file "$f" \
            --arg status "$file_status" \
            --argjson exit_code "$rc" \
            --slurpfile result "$out_file" \
            --arg error "$err_text" \
            'if $error == "" then {file: $file, status: $status, exit_code: $exit_code, result: $result[0]} else {file: $file, status: $status, exit_code: $exit_code, result: $result[0], error: $error} end' \
            >> "$results_ndjson"
    else
        combined_err="$(cat "$err_file" "$out_file")"
        jq -cn \
            --arg file "$f" \
            --arg status "$file_status" \
            --argjson exit_code "$rc" \
            --arg error "$combined_err" \
            '{file: $file, status: $status, exit_code: $exit_code, result: null, error: $error}' \
            >> "$results_ndjson"
    fi

    if [ "$json_mode" = true ]; then
        if [ -s "$out_file" ]; then
            cat "$out_file"
        fi
        if [ -s "$err_file" ]; then
            cat "$err_file" >&2
        fi
    else
        if [ "$rc" -eq 0 ]; then
            printf 'accepted: %s\n' "$(escape_cmd_data "$f")"
        else
            printf '::error file=%s::%s\n' \
                "$(escape_cmd_property "$f")" \
                "$(escape_cmd_data "proof verification $file_status (exit $rc): $f")" >&2
            if [ -s "$err_file" ]; then
                cat "$err_file" >&2
            elif [ -s "$out_file" ]; then
                cat "$out_file" >&2
            fi
        fi
    fi

    summary_rows+=("| $(format_markdown_code_cell "$f") | **$file_status** | \`$rc\` |")
done

overall_status="accepted"
if [ "$first_failure_rc" -ne 0 ]; then
    if [ "$has_refused" = true ]; then
        overall_status="refused"
    elif [ "$has_incomplete" = true ]; then
        overall_status="incomplete"
    else
        overall_status="error"
    fi
fi

results_json="$(jq -cs '.' "$results_ndjson")"

if [ -n "${GITHUB_OUTPUT-}" ]; then
    rand_hex="$(od -An -N16 -tx1 /dev/urandom)"
    rand_hex="${rand_hex//[[:space:]]/}"
    [ "${#rand_hex}" -eq 32 ] || fail "could not generate output delimiter"
    delim="ORD_${rand_hex}"
    {
        echo "status=$overall_status"
        echo "verified-count=$verified_count"
        printf 'results-json<<%s\n' "$delim"
        printf '%s\n' "$results_json"
        printf '%s\n' "$delim"
    } >> "$GITHUB_OUTPUT"
fi

if [ -n "${GITHUB_STEP_SUMMARY-}" ]; then
    {
        echo "### Ordinality offline proof verification"
        echo ""
        echo "- **Status:** \`$overall_status\`"
        echo "- **Verified:** \`$verified_count / ${#files[@]}\`"
        echo ""
        echo "| Proof bundle | Status | Exit code |"
        echo "| --- | --- | --- |"
        printf '%s\n' "${summary_rows[@]}"
    } >> "$GITHUB_STEP_SUMMARY"
fi

echo "verified $verified_count/${#files[@]} proof bundle(s) (status=$overall_status)"
exit "$first_failure_rc"
