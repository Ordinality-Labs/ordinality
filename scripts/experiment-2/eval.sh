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

e2e_strip_ord_from_plain() {
    local plain="$1"
    rm -rf "$plain/.ord" || return 1
    if [ -f "$plain/.git/info/exclude" ]; then
        awk '$0 != "/.ord/"' "$plain/.git/info/exclude" > "$plain/.git/info/exclude.experiment" || return 1
        mv "$plain/.git/info/exclude.experiment" "$plain/.git/info/exclude" || return 1
    fi
}

# Succeeds for pure repository setup helpers that depend only on the base
# colocated fixture (never on $EXPERIMENT_ROW or $EXPERIMENT_REMOTE) and can
# therefore be built once and copied into rows that share them.
e2e_is_cacheable_setup() {
    case "$1" in
        prepare_untracked|prepare_staged|prepare_topic|prepare_diverged|prepare_tag|prepare_pack)
            return 0
            ;;
    esac
    return 1
}

# Builds a cached colocated+plain fixture pair for a pure setup helper into
# $E2E_WORK/setup-cache/<setup>/{colocated,plain}. Cleans up and returns
# non-zero on failure so e2e_prepare_pair falls back to per-row setup.
e2e_build_setup_cache_entry() {
    local setup="$1"
    [ -n "${E2E_WORK:-}" ] && [ -n "${E2E_BASE_COLOCATED:-}" ] && [ -d "$E2E_BASE_COLOCATED" ] || return 1
    e2e_is_cacheable_setup "$setup" || return 1
    local cache_dir="$E2E_WORK/setup-cache"
    local cache_root="$cache_dir/$setup"
    local stage="$cache_dir/.${setup}.tmp.$$"
    rm -rf "$cache_root" "$stage" || return 1
    mkdir -p "$stage" || return 1
    if ! cp -a "$E2E_BASE_COLOCATED" "$stage/colocated"; then
        rm -rf "$stage"
        return 1
    fi
    local code
    code="$(e2e_run_eval "$stage/colocated" "$setup" "$stage/setup.out" "$stage/setup.err" "" "$stage" "")"
    if [ "$code" != 0 ] \
        || ! cp -a "$stage/colocated" "$stage/plain" \
        || ! e2e_strip_ord_from_plain "$stage/plain" \
        || ! mv "$stage" "$cache_root"; then
        rm -rf "$stage" "$cache_root"
        return 1
    fi
}

e2e_prepare_pair() {
    local row="$1" setup="$2" needs_remote="${3:-1}"
    local colocated="$row/colocated" plain="$row/plain"
    local remote_colocated="$row/remote-colocated.git" remote_plain="$row/remote-plain.git"
    [ -d "$row" ] || mkdir -p "$row" || return 1
    if [ "$setup" = "-" ] && [ -n "${E2E_BASE_PLAIN:-}" ] && [ -d "$E2E_BASE_PLAIN" ]; then
        e2e_copy_pair_parallel "$E2E_BASE_COLOCATED" "$colocated" "$E2E_BASE_PLAIN" "$plain" || return 1
    elif [ "$setup" != "-" ] && e2e_is_cacheable_setup "$setup" \
        && [ -n "${E2E_WORK:-}" ] \
        && [ -d "$E2E_WORK/setup-cache/$setup/colocated" ] \
        && [ -d "$E2E_WORK/setup-cache/$setup/plain" ]; then
        e2e_copy_pair_parallel "$E2E_WORK/setup-cache/$setup/colocated" "$colocated" "$E2E_WORK/setup-cache/$setup/plain" "$plain" || return 1
    else
        cp -a "$E2E_BASE_COLOCATED" "$colocated" || return 1
        if [ "$setup" != "-" ]; then
            local code
            code="$(e2e_run_eval "$colocated" "$setup" "$row/setup.out" "$row/setup.err" "" "$row" "")"
            if [ "$code" != 0 ]; then
                return 1
            fi
        fi
        cp -a "$colocated" "$plain" || return 1
        e2e_strip_ord_from_plain "$plain" || return 1
    fi
    if [ "$needs_remote" = 1 ]; then
        if [ "$setup" = "-" ] && [ -n "${E2E_BASE_REMOTE:-}" ] && [ -d "$E2E_BASE_REMOTE" ]; then
            e2e_copy_pair_parallel "$E2E_BASE_REMOTE" "$remote_colocated" "$E2E_BASE_REMOTE" "$remote_plain" || return 1
        else
            git clone -q --bare "$colocated" "$remote_colocated" || return 1
            cp -a "$remote_colocated" "$remote_plain" || return 1
        fi
        git -C "$colocated" remote add origin "$remote_colocated" || return 1
        git -C "$plain" remote add origin "$remote_plain" || return 1
    fi
}

e2e_prepare_drift_repo() {
    local row="$1" needs_remote="${2:-1}"
    local repo="$row/colocated" remote="$row/remote.git"
    [ -d "$row" ] || mkdir -p "$row" || return 1
    cp -a "$E2E_BASE_COLOCATED" "$repo" || return 1
    if [ "$needs_remote" = 1 ]; then
        if [ -n "${E2E_BASE_REMOTE:-}" ] && [ -d "$E2E_BASE_REMOTE" ]; then
            cp -a "$E2E_BASE_REMOTE" "$remote" || return 1
        else
            git clone -q --bare "$repo" "$remote" || return 1
        fi
        git -C "$repo" remote add origin "$remote" || return 1
    fi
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

# Shared child script executed under `timeout --kill-after=5 ... bash -uo pipefail -c`.
E2E_EVAL_SCRIPT_BODY='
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
'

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
        E2E_GIT_BIN="${E2E_GIT_BIN:-}" E2E_ORD_BIN="${E2E_ORD_BIN:-}" E2E_ORD_FAULT_BIN="${E2E_ORD_FAULT_BIN:-}" timeout --kill-after=5 "$timeout_s" "${BASH:-bash}" -uo pipefail -c "$E2E_EVAL_SCRIPT_BODY" experiment-eval "$repo" "$script" "$remote" "$row" "$command_name" "$side" "$helpers_arg" "$started" <"$E2E_NULL_INPUT" >"$out" 2>"$err"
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

# Parses a single-line `git <args...>` command that uses only unquoted
# metacharacter-free tokens, double-quoted literal arguments (including
# concatenation such as `--format="%(refname) %(objectname)"`), and standalone
# `"$EXPERIMENT_REMOTE"` arguments. Populates E2E_SIMPLE_GIT_ARGS and
# E2E_SIMPLE_GIT_REMOTE_IDX on success.
e2e_parse_simple_git_scenario() {
    local script="$1"
    E2E_SIMPLE_GIT_ARGS=()
    E2E_SIMPLE_GIT_REMOTE_IDX=()
    case "$script" in
        'git '*) ;;
        *) return 1 ;;
    esac
    case "$script" in
        *$'\n'*|*$'\r'*|*$'\t'*|*"'"*|*'`'*|*'\'*|*'!'*) return 1 ;;
    esac
    case "$script" in
        *'"'*|*'$'*) ;;
        *)
            case "$script" in
                *';'*|*'&'*|*'|'*|*'<'*|*'>'*|*'('*|*')'*|*'{'*|*'}'*|*'*'*|*'?'*|*'['*|*']'*|*'#'*) return 1 ;;
                *' ~'*|*'=~'*) return 1 ;;
            esac
            IFS=' ' read -r -a E2E_SIMPLE_GIT_ARGS <<< "$script"
            [ "${#E2E_SIMPLE_GIT_ARGS[@]}" -ge 2 ] && [ "${E2E_SIMPLE_GIT_ARGS[0]}" = "git" ]
            return
            ;;
    esac
    # Reject unquoted `$` immediately when there are no double quotes at all.
    case "$script" in
        *'"'*) ;;
        *) return 1 ;;
    esac

    local rest="$script" delim=' "' word chunk q had_parts word_is_remote
    while [[ "$rest" == ' '* ]]; do
        rest="${rest# }"
    done
    while [ -n "$rest" ]; do
        word=""
        had_parts=0
        word_is_remote=0
        while [ -n "$rest" ] && [[ "$rest" != ' '* ]]; do
            if [[ "$rest" == '"'* ]]; then
                rest="${rest#\"}"
                [[ "$rest" == *'"'* ]] || return 1
                q="${rest%%\"*}"
                rest="${rest#*\"}"
                if [[ "$q" == *'$'* ]]; then
                    if [ "$q" != '$EXPERIMENT_REMOTE' ] || [ "$had_parts" -ne 0 ]; then
                        return 1
                    fi
                    if [ -n "$rest" ] && [[ "$rest" != ' '* ]]; then
                        return 1
                    fi
                    word_is_remote=1
                else
                    word+="$q"
                fi
                had_parts=1
            else
                chunk="${rest%%[$delim]*}"
                rest="${rest#"$chunk"}"
                case "$chunk" in
                    *';'*|*'&'*|*'|'*|*'<'*|*'>'*|*'('*|*')'*|*'{'*|*'}'*|*'$'*|*'*'*|*'?'*|*'['*|*']'*|*'#'*)
                        return 1
                        ;;
                esac
                if [ "$had_parts" -eq 0 ] && [[ "$chunk" == '~'* ]]; then
                    return 1
                fi
                if [[ "$chunk" == *'=~'* ]]; then
                    return 1
                fi
                word+="$chunk"
                had_parts=1
            fi
        done
        if [ "$word_is_remote" -eq 1 ]; then
            E2E_SIMPLE_GIT_REMOTE_IDX+=("${#E2E_SIMPLE_GIT_ARGS[@]}")
            E2E_SIMPLE_GIT_ARGS+=("")
        else
            E2E_SIMPLE_GIT_ARGS+=("$word")
        fi
        while [[ "$rest" == ' '* ]]; do
            rest="${rest# }"
        done
    done
    [ "${#E2E_SIMPLE_GIT_ARGS[@]}" -ge 2 ] && [ "${E2E_SIMPLE_GIT_ARGS[0]}" = "git" ]
}

# Succeeds when a scenario fragment is a single-line `git <args...>` command
# (with optional double-quoted literals or standalone `"$EXPERIMENT_REMOTE"`)
# that can run directly without a bash eval wrapper.
e2e_is_simple_git_scenario() {
    e2e_parse_simple_git_scenario "$1"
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

    if command -v timeout >/dev/null 2>&1; then
        if [ -d "$repo_c" ] && [ -d "$repo_p" ]; then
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
            if e2e_parse_simple_git_scenario "$script"; then
                if ! e2e_check_git_bin_for_direct "$out_c" "$err_c" "$out_p" "$err_p"; then
                    return 0
                fi
                local args_c=("${E2E_SIMPLE_GIT_ARGS[@]:1}")
                local args_p=("${E2E_SIMPLE_GIT_ARGS[@]:1}")
                local idx pid_c pid_p code_c=0 code_p=0
                for idx in "${E2E_SIMPLE_GIT_REMOTE_IDX[@]}"; do
                    args_c[idx - 1]="$remote_c"
                    args_p[idx - 1]="$remote_p"
                done
                timeout --kill-after=5 "$timeout_s" "$E2E_GIT_BIN" -C "$repo_c" "${args_c[@]}" <"$E2E_NULL_INPUT" >"$out_c" 2>"$err_c" &
                pid_c=$!
                timeout --kill-after=5 "$timeout_s" "$E2E_GIT_BIN" -C "$repo_p" "${args_p[@]}" <"$E2E_NULL_INPUT" >"$out_p" 2>"$err_p" &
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

        local helpers_arg="" started_c="$out_c.started" started_p="$out_p.started"
        local pid_c pid_p code_c=0 code_p=0
        if e2e_script_needs_helpers "$script"; then
            helpers_arg="$E2E_HELPERS_PATH"
        fi
        : > "$started_c"
        : > "$started_p"
        E2E_GIT_BIN="${E2E_GIT_BIN:-}" E2E_ORD_BIN="${E2E_ORD_BIN:-}" E2E_ORD_FAULT_BIN="${E2E_ORD_FAULT_BIN:-}" \
            timeout --kill-after=5 "$timeout_s" "${BASH:-bash}" -uo pipefail -c "$E2E_EVAL_SCRIPT_BODY" \
            experiment-eval "$repo_c" "$script" "$remote_c" "$row" "$command_name" colocated "$helpers_arg" "$started_c" \
            <"$E2E_NULL_INPUT" >"$out_c" 2>"$err_c" &
        pid_c=$!
        E2E_GIT_BIN="${E2E_GIT_BIN:-}" E2E_ORD_BIN="${E2E_ORD_BIN:-}" E2E_ORD_FAULT_BIN="${E2E_ORD_FAULT_BIN:-}" \
            timeout --kill-after=5 "$timeout_s" "${BASH:-bash}" -uo pipefail -c "$E2E_EVAL_SCRIPT_BODY" \
            experiment-eval "$repo_p" "$script" "$remote_p" "$row" "$command_name" plain "$helpers_arg" "$started_p" \
            <"$E2E_NULL_INPUT" >"$out_p" 2>"$err_p" &
        pid_p=$!
        wait "$pid_c" || code_c=$?
        wait "$pid_p" || code_p=$?
        if [ ! -s "$started_c" ]; then
            code_c="launch-failed:$code_c"
        fi
        if [ ! -s "$started_p" ]; then
            code_p="launch-failed:$code_p"
        fi
        : > "$started_c"
        : > "$started_p"
        E2E_EVAL_CODE_C="$code_c"
        E2E_EVAL_CODE_P="$code_p"
        return 0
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
