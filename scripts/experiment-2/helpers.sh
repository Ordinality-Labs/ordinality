# shellcheck shell=bash
# Slim helper functions sourced by scenario, setup, drift, and IDE eval
# subshells in scripts/experiment-2/lib.sh. Kept fork-free at top level so
# sourcing it across hundreds of eval calls adds minimal overhead.

# The exit status of an injected crash (ORD_TEST_FAULT in the
# fault-injection ord build; crates/pqvcs-cli/src/git/sync.rs).
E2E_FAULT_EXIT=86

e2e_is_windows() {
    case "${OS:-}" in
        Windows_NT) return 0 ;;
    esac
    case "$(uname -s 2>/dev/null || printf unknown)" in
        MINGW*|MSYS*|CYGWIN*) return 0 ;;
    esac
    return 1
}

e2e_native_path() {
    # Paths handed to the native ord binary through the environment: Git Bash
    # converts arguments but not arbitrary variables.
    if e2e_is_windows && command -v cygpath >/dev/null 2>&1; then
        cygpath -w "$1"
    else
        printf '%s' "$1"
    fi
}

# Helpers available to trusted setup, scenario, drift and IDE fragments.
# The matrix's --git choice is used by every direct Git invocation here and is
# exported as ORD_GIT so the bridge uses the same binary.
git() {
    command "$E2E_GIT_BIN" "$@"
}

ord() {
    "$E2E_ORD_BIN" "$@"
}

# Runs a command that a fragment expects to end with a given exit status; any
# other status fails the fragment. Under the fragment's errexit this is how a
# deliberately unsuccessful intermediate step is written.
expect_exit() {
    local want="$1" got=0
    shift
    "$@" || got=$?
    if [ "$got" != "$want" ]; then
        printf 'expect_exit: expected exit %s, got %s: %s\n' "$want" "$got" "$*" >&2
        return 1
    fi
}

# Asks the command for its usage text. Exit 0, or exit 1 or 129 with a usage
# message, means Git dispatched the command and parsed -h; anything else, such
# as "not a git command" or a helper that cannot start, keeps its status.
git_help() {
    local out code=0
    out="$(git "$EXPERIMENT_COMMAND" -h 2>&1)" || code=$?
    case "$code" in
        0) printf '%s\n' "$out"; return 0 ;;
        1|129) case "$out" in *[Uu]sage:*) printf '%s\n' "$out"; return 0 ;; esac ;;
    esac
    printf '%s\n' "$out" >&2
    return "$code"
}

git_p4_clone_help() {
    local out code=0
    out="$(git p4 clone -h 2>&1)" || code=$?
    # Git for Windows 2.47 lists p4 but ships the helper with a python2
    # shebang and no python2 executable. If that packaging failure is what
    # happened, run the same helper with the available Python so the row still
    # exercises the command implementation instead of only the broken shebang.
    if [ "$code" != 0 ] && printf '%s' "$out" | grep -q "appears to be a git command"; then
        local p4_script python_bin fallback_out fallback_code=0
        p4_script="$(git --exec-path)/git-p4"
        if command -v python >/dev/null 2>&1 && [ -f "$p4_script" ]; then
            python_bin="$(command -v python)"
            fallback_out="$("$python_bin" "$p4_script" clone -h 2>&1)" || fallback_code=$?
            if [ "$fallback_code" -eq 0 ]; then
                out="$fallback_out"
                code=0
            fi
        fi
    fi
    printf '%s\n' "$out"
    [ "$code" -eq 0 ] || return "$code"
    case "$out" in
        *'Usage: git-p4 clone'*|*'Usage: git-p4.py clone'*) return 0 ;;
    esac
    return 1
}

# Runs a remote helper's capabilities exchange, which needs no network.
git_remote_capabilities() {
    printf 'capabilities\n\n' | git "$EXPERIMENT_COMMAND" origin "$1"
}

# Writes a pack holding one blob this repository does not have yet to $1 and
# prints the blob id, so pack-reading commands get a real, non-empty pack.
foreign_blob_pack() {
    local source blob
    source="$EXPERIMENT_ROW/foreign-$(basename "$PWD").git"
    git init -q --bare "$source"
    blob="$(printf 'foreign blob\n' | git --git-dir="$source" hash-object -w --stdin)"
    printf '%s\n' "$blob" | git --git-dir="$source" pack-objects -q --stdout > "$1"
    printf '%s\n' "$blob"
}

git_no_args() {
    git "$EXPERIMENT_COMMAND"
}

prepare_untracked() {
    printf 'matrix edit\n' >> README.md
    printf 'new file\n' > new-file.txt
}

prepare_staged() {
    prepare_untracked
    git add README.md new-file.txt
}

prepare_topic() {
    git branch topic HEAD
    git checkout -q topic
    printf 'topic\n' > topic.txt
    git add topic.txt
    git commit -q -m 'topic commit'
    git checkout -q main
}

prepare_diverged() {
    prepare_topic
    printf 'main\n' > main.txt
    git add main.txt
    git commit -q -m 'main commit'
}

prepare_conflict() {
    git checkout -q -b topic
    printf 'topic side\n' > conflict.txt
    git add conflict.txt
    git commit -q -m 'topic conflict'
    git checkout -q main
    printf 'main side\n' > conflict.txt
    git add conflict.txt
    git commit -q -m 'main conflict'
}

prepare_tag() {
    git tag -a -m 'release v1' v1 HEAD
}

prepare_patch() {
    printf 'patch line\n' >> README.md
    git add README.md
    git commit -q -m 'patch commit'
    git format-patch -1 --stdout HEAD > change.patch
    git reset --hard -q HEAD~1
}

# Leaves change.mbox, a format-patch mail for a commit that is not on any branch.
prepare_mail_patch() {
    git checkout -q -b mail-patch
    printf 'patch line\n' >> README.md
    git commit -q -a -m 'mailed change'
    git format-patch -1 --stdout > change.mbox
    git checkout -q main
    git branch -q -D mail-patch
}

prepare_pack() {
    git repack -a -d -q
}

prepare_ord_undo() {
    printf 'undone\n' > undone.txt
    ord save -m 'experiment: undone commit'
    ord undo
}

prepare_ord_paths_source() {
    local source="$EXPERIMENT_ROW/ord-path-source"
    git init -q --template= -b main "$source"
    (
        cd "$source" || exit 1
        mkdir -p .sor
        printf 'hostile\n' > .sor/poison.txt
        git add .sor/poison.txt
        git commit -q -m 'commit holding ord paths'
    )
}

dr_commit_file() {
    local path="$1" text="$2" message="$3"
    printf '%s\n' "$text" > "$path"
    git add "$path"
    git commit -q -m "$message"
}

dr_make_parked_ref() {
    dr_commit_file parked.txt 'parked commit' 'git parked candidate'
    local commit
    commit="$(git rev-parse HEAD)"
    git reset --hard -q HEAD~1
    git update-ref refs/sor/parked/main/1 "$commit"
}

dr_capture_commit_for_retention() {
    local commit
    commit="$(git rev-parse "${1:-HEAD}")" || return 1
    [ -n "${EXPERIMENT_ROW:-}" ] || return 1
    printf '%s\n' "$commit" >> "$EXPERIMENT_ROW/commits-explicit"
}

ord_fault() {
    # Run the fault-injection ord build (feature `fault-injection`) with
    # ORD_TEST_FAULT=<spec>. The fault fires inside ord at the named export
    # point, so it lands at the same code boundary on every platform and Git
    # runs unwrapped. `<point>.reached` in <dir> proves the point was hit.
    local spec="$1" dir="$2"
    shift 2
    if [ -z "${E2E_ORD_FAULT_BIN:-}" ] || [ ! -x "$E2E_ORD_FAULT_BIN" ]; then
        printf 'no fault-injection ord binary (set ORD_EXPERIMENT_2_FAULT_BIN or let the harness build it)\n' >&2
        return 90
    fi
    mkdir -p "$dir" || return 90
    ORD_TEST_FAULT="$spec" ORD_TEST_FAULT_DIR="$(e2e_native_path "$dir")" "$E2E_ORD_FAULT_BIN" "$@"
}

run_export_fault_case() {
    # Stop ord with an injected crash (a process exit that skips all cleanup)
    # at one export fault point. The following explicit sync in the drift row
    # is the recovery under test.
    local point="$1"
    local dir="$EXPERIMENT_ROW/export-fault-$point" code=0 head
    if [ "$point" = head-written ]; then
        # Undoing the import of a Git-side HEAD move exports a return to main.
        # An ordinary save on fault-feature moves fault-feature itself, so it
        # no longer exercises the HEAD write.
        git checkout -q -b fault-feature HEAD~1 || return 90
        ord git sync || return 90
        # Plain `ord undo` is deliberate: the import must not be shadowed by
        # a line-endings-only snapshot when checkout conversion is enabled.
    else
        printf 'fault trigger\n' > "fault-$point.txt"
    fi
    if [ "$point" = rescue-recorded ]; then
        git add "fault-$point.txt"
        # Leave a working-copy version that differs from the staged one, so
        # the staged tree is distinct from the saved target tree and index
        # capture has a staged version to rescue.
        printf 'fault trigger (unstaged)\n' > "fault-$point.txt"
    fi
    if [ "$point" = head-written ]; then
        ord_fault "$point" "$dir" undo || code=$?
    else
        ord_fault "$point" "$dir" save -m "fault injection at $point" || code=$?
    fi
    if [ ! -f "$dir/$point.reached" ] || [ "$code" != "$E2E_FAULT_EXIT" ]; then
        printf 'ord did not stop at export point %s (reached=%s exit=%s)\n' "$point" "$([ -f "$dir/$point.reached" ] && printf yes || printf no)" "$code" >&2
        return 90
    fi
    if [ ! -f .sor/git/export-pending ]; then
        printf 'ord stopped at %s but left no export marker to recover from\n' "$point" >&2
        return 90
    fi
    case "$point" in
        head-written)
            head="$(git symbolic-ref -q HEAD)" || head=
            if [ "$head" != refs/heads/main ]; then
                printf 'the HEAD write did not happen before the crash (HEAD is %s)\n' "${head:-detached}" >&2
                return 90
            fi
            ;;
        index-done)
            if ! git ls-files --error-unmatch "fault-$point.txt" >/dev/null 2>&1 \
                || [ "$(git write-tree)" != "$(git rev-parse 'HEAD^{tree}')" ]; then
                printf 'the replacement index was not installed before the crash\n' >&2
                return 90
            fi
            ;;
    esac
    return 0
}

run_ref_transaction_injection() {
    # Pause ord right after the export marker is written, which is after the
    # bridge's import/read phase and before its ref transaction, then make a
    # Git-side commit and let ord continue. ord's save may fail on the moved
    # ref; the drift row's sync and retention checks decide the outcome.
    local dir="$EXPERIMENT_ROW/ref-injection" pid code=0 waited=0
    mkdir -p "$dir" || return 90
    printf 'trigger\n' > injected-trigger.txt
    ord_fault marker-written:pause "$dir" save -m 'injected sync race' &
    pid=$!
    while [ ! -f "$dir/marker-written.reached" ]; do
        if ! kill -0 "$pid" 2>/dev/null || [ "$waited" -ge 6000 ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" || code=$?
            printf 'ord never paused before the ref transaction (exit %s)\n' "$code" >&2
            return 90
        fi
        sleep 0.01 2>/dev/null || sleep 1
        waited=$((waited + 1))
    done
    printf 'injected\n' > injected-during-sync.txt
    git add injected-during-sync.txt || code=$?
    git commit -q -m 'injected during ref transaction' || code=$?
    : > "$dir/marker-written.release"
    if [ "$code" != 0 ]; then
        wait "$pid" || true
        printf 'the injected Git commit failed\n' >&2
        return 90
    fi
    wait "$pid" || code=$?
    printf 'ord save exited %s after the injected commit\n' "$code"
    : > "$dir/injected"
}
