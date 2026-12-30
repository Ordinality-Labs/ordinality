# shellcheck shell=bash
# Direct parallel eval and fixture-copy helpers sourced by
# scripts/experiment-2/lib.sh.

# Runs two independent `cp -a` copies concurrently with stdin detached from
# the matrix loop, waits for both PIDs, and returns non-zero if either fails.
e2e_copy_pair_parallel() {
    local src_a="$1" dst_a="$2" src_b="$3" dst_b="$4"
    local pid_a pid_b rc_a=0 rc_b=0
    cp -a "$src_a" "$dst_a" <"$E2E_NULL_INPUT" &
    pid_a=$!
    cp -a "$src_b" "$dst_b" <"$E2E_NULL_INPUT" &
    pid_b=$!
    wait "$pid_a" || rc_a=$?
    wait "$pid_b" || rc_b=$?
    [ "$rc_a" -eq 0 ] && [ "$rc_b" -eq 0 ]
}

# Succeeds when a scenario or setup fragment references any symbol defined in
# scripts/experiment-2/helpers.sh beyond the inline git/ord wrappers.
e2e_script_needs_helpers() {
    case "$1" in
        *E2E_FAULT_EXIT*|*e2e_is_windows*|*e2e_native_path*|*expect_exit*|*git_help*|*git_p4_clone_help*|*git_remote_capabilities*|*foreign_blob_pack*|*git_no_args*|*prepare_*|*dr_*|*ord_fault*|*run_export_fault_case*|*run_ref_transaction_injection*)
            return 0
            ;;
    esac
    return 1
}

e2e_run_eval() {
    # Prints the scenario's exit status, or `launch-failed:<status>` when the
    # supervisor or the child shell failed before the scenario started.
    local repo="$1" script="$2" out="$3" err="$4" remote="${5:-}" row="${6:-}" command_name="${7:-}" side="${8:-}"
    local code timeout_s="${E2E_SCENARIO_TIMEOUT:-120}" started="$3.started" helpers_arg=""
    if e2e_script_needs_helpers "$script"; then
        helpers_arg="$E2E_HELPERS_PATH"
    fi
    : > "$started"
    set +e
    if command -v timeout >/dev/null 2>&1; then
        # Scenario fragments are trusted, but a Git command that blocks must be
        # a failed row, not a harness that never finishes. Define lightweight
        # git/ord wrappers inline and source helpers.sh only when needed.
        E2E_GIT_BIN="${E2E_GIT_BIN:-}" E2E_ORD_BIN="${E2E_ORD_BIN:-}" E2E_ORD_FAULT_BIN="${E2E_ORD_FAULT_BIN:-}" timeout --kill-after=5 "$timeout_s" "${BASH:-bash}" -uo pipefail -c '
            if [ -n "$7" ]; then
                source "$7"
            else
                git() { command "$E2E_GIT_BIN" "$@"; }
                ord() { "$E2E_ORD_BIN" "$@"; }
            fi
            cd "$1" || exit 99
            export EXPERIMENT_REMOTE="$3"
            export EXPERIMENT_ROW="$4"
            export EXPERIMENT_COMMAND="$5"
            export EXPERIMENT_SIDE="$6"
            printf 1 > "$8" || exit 99
            # The first failing step ends the fragment with its own status. A
            # step that is meant to fail uses `expect_exit <status> ...`.
            set -eo pipefail
            eval "$2"
        ' experiment-eval "$repo" "$script" "$remote" "$row" "$command_name" "$side" "$helpers_arg" "$started" <"$E2E_NULL_INPUT" >"$out" 2>"$err"
        code=$?
    else
        (
            cd "$repo" || exit 99
            export EXPERIMENT_REMOTE="$remote"
            export EXPERIMENT_ROW="$row"
            export EXPERIMENT_COMMAND="$command_name"
            export EXPERIMENT_SIDE="$side"
            printf 1 > "$started" || exit 99
            set -eo pipefail
            eval "$script"
        ) <"$E2E_NULL_INPUT" >"$out" 2>"$err"
        code=$?
    fi
    set -e
    if [ ! -s "$started" ]; then
        code="launch-failed:$code"
    fi
    : > "$started"
    printf '%s\n' "$code"
}

# Succeeds when a scenario fragment is a single-line, metacharacter-free
# `git <args...>` command that can run directly without a bash eval wrapper.
e2e_is_simple_git_scenario() {
    local script="$1"
    case "$script" in
        'git '*) ;;
        *) return 1 ;;
    esac
    case "$script" in
        *$'\n'*|*$'\r'*|*$'\t'*) return 1 ;;
        *';'*|*'&'*|*'|'*|*'<'*|*'>'*|*'('*|*')'*|*'{'*|*'}'*) return 1 ;;
        *'$'*|*'`'*|*"'"*|*'"'*|*'\'*|*'*'*|*'?'*|*'['*|*']'*|*'#'*|*'!'*) return 1 ;;
        *' ~'*|*'=~'*) return 1 ;;
    esac
    local args=()
    IFS=' ' read -r -a args <<< "$script"
    [ "${#args[@]}" -ge 2 ] && [ "${args[0]}" = "git" ]
}

e2e_check_git_bin_for_direct() {
    local out_c="$1" err_c="$2" out_p="$3" err_p="$4"
    if [ -z "${E2E_GIT_BIN:-}" ]; then
        : > "$out_c"
        : > "$out_p"
        printf 'E2E_GIT_BIN is not set\n' > "$err_c"
        printf 'E2E_GIT_BIN is not set\n' > "$err_p"
        E2E_EVAL_CODE_C="launch-failed:127"
        E2E_EVAL_CODE_P="launch-failed:127"
        return 1
    fi
    case "$E2E_GIT_BIN" in
        */*)
            if [ ! -e "$E2E_GIT_BIN" ]; then
                : > "$out_c"
                : > "$out_p"
                printf '%s: No such file or directory\n' "$E2E_GIT_BIN" > "$err_c"
                printf '%s: No such file or directory\n' "$E2E_GIT_BIN" > "$err_p"
                E2E_EVAL_CODE_C="launch-failed:127"
                E2E_EVAL_CODE_P="launch-failed:127"
                return 1
            fi
            if [ -d "$E2E_GIT_BIN" ] || [ ! -x "$E2E_GIT_BIN" ]; then
                : > "$out_c"
                : > "$out_p"
                printf '%s: Permission denied\n' "$E2E_GIT_BIN" > "$err_c"
                printf '%s: Permission denied\n' "$E2E_GIT_BIN" > "$err_p"
                E2E_EVAL_CODE_C="launch-failed:126"
                E2E_EVAL_CODE_P="launch-failed:126"
                return 1
            fi
            ;;
        *)
            # Use `type -P` instead of `command -v` so the `git()` shell
            # function from helpers.sh does not shadow PATH resolution.
            if ! type -P "$E2E_GIT_BIN" >/dev/null 2>&1; then
                : > "$out_c"
                : > "$out_p"
                printf '%s: command not found\n' "$E2E_GIT_BIN" > "$err_c"
                printf '%s: command not found\n' "$E2E_GIT_BIN" > "$err_p"
                E2E_EVAL_CODE_C="launch-failed:127"
                E2E_EVAL_CODE_P="launch-failed:127"
                return 1
            fi
            ;;
    esac
    return 0
}

# Applies the git_help normalization rules from scripts/experiment-2/helpers.sh
# in the parent shell and stores the resulting status in E2E_EVAL_CODE.
e2e_finalize_git_help_side() {
    local code="$1" out="$2" err="$3" content=""
    case "$code" in
        125|126|127)
            mv -f "$out" "$err"
            : > "$out"
            E2E_EVAL_CODE="launch-failed:$code"
            return 0
            ;;
        0)
            : > "$err"
            E2E_EVAL_CODE="0"
            return 0
            ;;
        1|129)
            IFS= read -r -d '' content < "$out" || true
            case "$content" in
                *[Uu]sage:*)
                    : > "$err"
                    E2E_EVAL_CODE="0"
                    return 0
                    ;;
            esac
            ;;
    esac
    mv -f "$out" "$err"
    : > "$out"
    E2E_EVAL_CODE="$code"
}

e2e_finalize_direct_git_side() {
    local code="$1"
    case "$code" in
        125|126|127)
            E2E_EVAL_CODE="launch-failed:$code"
            ;;
        *)
            E2E_EVAL_CODE="$code"
            ;;
    esac
}

# Runs a scenario for both colocated and plain repositories, storing the two
# exit statuses in E2E_EVAL_CODE_C and E2E_EVAL_CODE_P without $(...) subshells
# on the direct parallel fast paths (`git_help` and simple single-line `git`).
e2e_run_eval_pair() {
    local repo_c="$1" repo_p="$2" script="$3"
    local out_c="$4" err_c="$5" out_p="$6" err_p="$7"
    local remote_c="${8:-}" remote_p="${9:-}" row="${10:-}" command_name="${11:-}"
    local timeout_s="${E2E_SCENARIO_TIMEOUT:-120}"

    if command -v timeout >/dev/null 2>&1 && [ -d "$repo_c" ] && [ -d "$repo_p" ]; then
        if [ "$script" = "git_help" ] && [ -n "$command_name" ]; then
            if ! e2e_check_git_bin_for_direct "$out_c" "$err_c" "$out_p" "$err_p"; then
                return 0
            fi
            local pid_c pid_p code_c=0 code_p=0
            timeout --kill-after=5 "$timeout_s" "$E2E_GIT_BIN" -C "$repo_c" "$command_name" -h <"$E2E_NULL_INPUT" >"$out_c" 2>&1 &
            pid_c=$!
            timeout --kill-after=5 "$timeout_s" "$E2E_GIT_BIN" -C "$repo_p" "$command_name" -h <"$E2E_NULL_INPUT" >"$out_p" 2>&1 &
            pid_p=$!
            wait "$pid_c" || code_c=$?
            wait "$pid_p" || code_p=$?
            e2e_finalize_git_help_side "$code_c" "$out_c" "$err_c"
            E2E_EVAL_CODE_C="$E2E_EVAL_CODE"
            e2e_finalize_git_help_side "$code_p" "$out_p" "$err_p"
            E2E_EVAL_CODE_P="$E2E_EVAL_CODE"
            return 0
        fi
        if e2e_is_simple_git_scenario "$script"; then
            if ! e2e_check_git_bin_for_direct "$out_c" "$err_c" "$out_p" "$err_p"; then
                return 0
            fi
            local args=() pid_c pid_p code_c=0 code_p=0
            IFS=' ' read -r -a args <<< "$script"
            timeout --kill-after=5 "$timeout_s" "$E2E_GIT_BIN" -C "$repo_c" "${args[@]:1}" <"$E2E_NULL_INPUT" >"$out_c" 2>"$err_c" &
            pid_c=$!
            timeout --kill-after=5 "$timeout_s" "$E2E_GIT_BIN" -C "$repo_p" "${args[@]:1}" <"$E2E_NULL_INPUT" >"$out_p" 2>"$err_p" &
            pid_p=$!
            wait "$pid_c" || code_c=$?
            wait "$pid_p" || code_p=$?
            e2e_finalize_direct_git_side "$code_c"
            E2E_EVAL_CODE_C="$E2E_EVAL_CODE"
            e2e_finalize_direct_git_side "$code_p"
            E2E_EVAL_CODE_P="$E2E_EVAL_CODE"
            return 0
        fi
    fi

    local pid_c pid_p rc_c=0 rc_p=0 code_file_c="$out_c.eval-code" code_file_p="$out_p.eval-code"
    e2e_run_eval "$repo_c" "$script" "$out_c" "$err_c" "$remote_c" "$row" "$command_name" colocated <"$E2E_NULL_INPUT" >"$code_file_c" &
    pid_c=$!
    e2e_run_eval "$repo_p" "$script" "$out_p" "$err_p" "$remote_p" "$row" "$command_name" plain <"$E2E_NULL_INPUT" >"$code_file_p" &
    pid_p=$!
    wait "$pid_c" || rc_c=$?
    wait "$pid_p" || rc_p=$?
    E2E_EVAL_CODE_C=""
    E2E_EVAL_CODE_P=""
    IFS= read -r E2E_EVAL_CODE_C < "$code_file_c" || true
    IFS= read -r E2E_EVAL_CODE_P < "$code_file_p" || true
    rm -f "$code_file_c" "$code_file_p"
    [ -n "$E2E_EVAL_CODE_C" ] || E2E_EVAL_CODE_C="launch-failed:$((rc_c == 0 ? 1 : rc_c))"
    [ -n "$E2E_EVAL_CODE_P" ] || E2E_EVAL_CODE_P="launch-failed:$((rc_p == 0 ? 1 : rc_p))"
}
