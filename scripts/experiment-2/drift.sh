# shellcheck shell=bash
# Drift ledger, retention-check, and drift-matrix helpers sourced by
# scripts/experiment-2/lib.sh.

# The commits either side has: Git's refs, HEAD and reflogs, and every commit
# the Repository exported or imported. The bridge writes refs without reflog
# entries, so an ord-side commit that a later undo moved off every ref is only
# found through the mapping.
e2e_collect_commit_ledger() {
    local repo="$1" out="$2"
    (
        cd "$repo" || exit 1
        {
            "$E2E_ORD_BIN" git mapping 2>/dev/null <"${E2E_NULL_INPUT:-/dev/null}" | awk '{ print $1 }' || true
            git rev-list --all 2>/dev/null || true
            git rev-list HEAD 2>/dev/null || true
            git reflog --all --format=%H 2>/dev/null || true
            git reflog --format=%H 2>/dev/null || true
            git for-each-ref --format='%(objectname)' 2>/dev/null || true
        } | sed '/^[[:space:]]*$/d' | LC_ALL=C sort -u
    ) > "$out"
}

e2e_reachable_commits() {
    local repo="$1" out="$2"
    (
        cd "$repo" || exit 1
        {
            git rev-list --all 2>/dev/null || true
            git rev-list HEAD 2>/dev/null || true
        } | sed '/^[[:space:]]*$/d' | LC_ALL=C sort -u
    ) > "$out"
}

# The newest ordinary undo Operation in an `ord log --ops` listing. `undo run`
# is a different Operation type and must not be selected.
e2e_undo_operation_prefix() {
    awk '$3 == "undo" && $4 != "run" { print $1; exit }' "$1"
}

# Verifies retained undo commits by recovery, not by object-database presence:
# copy the whole repository, remove unreachable candidate commit objects from
# the copy, undo the undo there, and require the copy to pass ord verify and
# git fsck before accepting any re-exported commit IDs. The original row is
# left exactly as its scenario and sync ended.
e2e_verify_undo_recovery() {
    local repo="$1" row="$2" candidates="$3" recovered="$4"
    local copy="$row/recovery-copy" ops="$row/recovery-ord-ops" absent="$row/recovery-absent-before"
    local undo_op code count=0 commit type_code
    : > "$recovered"
    : > "$absent"
    [ -s "$candidates" ] || return 0
    if [ -e "$copy" ]; then
        e2e_problem "scratch recovery copy already exists: $copy"
        return 1
    fi
    if ! cp -a "$repo" "$copy"; then
        e2e_problem "could not copy the repository for scratch undo recovery"
        return 1
    fi

    # Reflog entries may keep the original Git object alive. Remove that copy
    # first; otherwise cat-file afterwards would prove only object existence,
    # which is exactly what this check is not allowed to accept.
    code="$(e2e_run_capture "$copy" "$row/recovery-reflog-expire.out" "$row/recovery-reflog-expire.err" git reflog expire --expire=now --all)"
    if [ "$code" != 0 ]; then
        e2e_problem "could not expire reflogs in the scratch recovery copy: $(e2e_first_line "$row/recovery-reflog-expire.err")"
        return 1
    fi
    code="$(e2e_run_capture "$copy" "$row/recovery-gc.out" "$row/recovery-gc.err" git gc --prune=now)"
    if [ "$code" != 0 ]; then
        e2e_problem "could not prune the scratch recovery copy: $(e2e_first_line "$row/recovery-gc.err")"
        return 1
    fi
    while IFS= read -r commit; do
        [ -n "$commit" ] || continue
        type_code="$(e2e_run_capture "$copy" "$row/recovery-pre-cat-file.out" "$row/recovery-pre-cat-file.err" git cat-file -e "$commit")"
        if [ "$type_code" = 0 ]; then
            e2e_problem "scratch recovery could not remove the pre-existing Git object for $commit, so re-export cannot be proven"
            return 1
        fi
        printf '%s\n' "$commit" >> "$absent"
    done < "$candidates"

    code="$(e2e_run_capture "$copy" "$ops" "$row/recovery-ord-ops.err" "$E2E_ORD_BIN" log --ops)"
    if [ "$code" != 0 ]; then
        e2e_problem "could not list operations in the scratch recovery copy: $(e2e_first_line "$row/recovery-ord-ops.err")"
        return 1
    fi
    undo_op="$(e2e_undo_operation_prefix "$ops")"
    if [ -z "$undo_op" ]; then
        e2e_problem "scratch recovery found no ordinary undo operation to undo"
        return 1
    fi
    code="$(e2e_run_capture "$copy" "$row/recovery-undo.out" "$row/recovery-undo.err" "$E2E_ORD_BIN" undo --op "$undo_op")"
    if [ "$code" != 0 ]; then
        e2e_problem "scratch recovery with ord undo --op $undo_op failed: $(e2e_first_line "$row/recovery-undo.err")"
        return 1
    fi
    code="$(e2e_run_capture "$copy" "$row/recovery-verify.out" "$row/recovery-verify.err" "$E2E_ORD_BIN" verify)"
    if [ "$code" != 0 ]; then
        e2e_problem "ord verify failed in the scratch recovery copy: $(e2e_first_line "$row/recovery-verify.err")"
        return 1
    fi
    code="$(e2e_run_capture "$copy" "$row/recovery-fsck.out" "$row/recovery-fsck.err" git fsck --strict)"
    if [ "$code" != 0 ]; then
        e2e_problem "git fsck --strict failed in the scratch recovery copy: $(e2e_first_line "$row/recovery-fsck.err")"
        return 1
    fi
    while IFS= read -r commit; do
        [ -n "$commit" ] || continue
        type_code="$(e2e_run_capture "$copy" "$row/recovery-cat-file.out" "$row/recovery-cat-file.err" git cat-file -t "$commit")"
        if [ "$type_code" = 0 ] && [ "$(sed -n '1p' "$row/recovery-cat-file.out")" = commit ]; then
            printf '%s\n' "$commit" >> "$recovered"
            count=$((count + 1))
        fi
    done < "$candidates"
    if [ "$count" -gt 0 ]; then
        e2e_note "scratch recovery with ord undo --op $undo_op re-exported $count commit(s) and passed ord verify and git fsck --strict"
    fi
    return 0
}

# A commit counts as retained when a Git ref or HEAD reaches it, when its full
# Git_ID is in the Repository's Mapping (`ord git mapping`), when the legacy
# current-ancestry ord log shows it as mapped, or when scratch undo recovery
# re-exports it. An object that is only still in .git/objects does not count:
# git gc can drop it.
e2e_check_commit_retention() {
    local repo="$1" union="$2" row="$3" case_name="${4:-}"
    local pre_reach_rc="${5:-}" pre_map_rc="${6:-}" pre_log_rc="${7:-}"
    local reachable="$row/reachable-after" ord_log="$row/ord-log-after" missing="$row/missing-commits"
    local mapping="$row/ord-mapping-after"
    local candidates="$row/candidate-missing-commits" recovered="$row/recovered-commits"
    : > "$candidates"
    : > "$recovered"
    : > "$missing"
    if [ -n "$pre_reach_rc" ]; then
        if [ "$pre_reach_rc" != 0 ]; then
            e2e_problem "could not enumerate reachable Git commits after sync"
            return
        fi
    elif ! e2e_reachable_commits "$repo" "$reachable"; then
        e2e_problem "could not enumerate reachable Git commits after sync"
        return
    fi
    local map_code="$pre_map_rc"
    [ -n "$map_code" ] || map_code="$(e2e_run_capture "$repo" "$mapping" "$row/ord-mapping.err" "$E2E_ORD_BIN" git mapping)"
    if [ "$map_code" != 0 ]; then
        e2e_problem "could not read ord git mapping while checking commit retention: $(e2e_first_line "$row/ord-mapping.err")"
        return
    fi
    local log_code="$pre_log_rc"
    [ -n "$log_code" ] || log_code="$(e2e_run_capture "$repo" "$ord_log" "$row/ord-log.err" "$E2E_ORD_BIN" log)"
    if [ "$log_code" != 0 ]; then
        e2e_problem "could not read ord log while checking commit retention: $(e2e_first_line "$row/ord-log.err")"
        return
    fi
    awk '
        phase == 1 {
            sub(/\r$/, "")
            if ($0 != "") keep[$0] = 1
            next
        }
        phase == 2 {
            sub(/\r$/, "")
            if (NF > 0 && $1 != "") keep[$1] = 1
            next
        }
        phase == 3 {
            sub(/\r$/, "")
            s = $0
            while ((pos = index(s, "git:")) > 0) {
                s = substr(s, pos + 4)
                if (length(s) >= 12) {
                    log_prefix[substr(s, 1, 12)] = 1
                }
            }
            next
        }
        phase == 4 {
            sub(/\r$/, "")
            if ($0 == "") next
            if ($0 in keep) next
            if (substr($0, 1, 12) in log_prefix) next
            print $0
        }
    ' phase=1 "$reachable" phase=2 "$mapping" phase=3 "$ord_log" phase=4 "$union" > "$candidates"

    # `git gc` may delete an undone commit from `.git` even though its signed
    # export record is retained. That case cannot be checked by object
    # existence or by the current-ancestry log, so prove recovery in a copy.
    if [ "$case_name" = gc-after-undo ] && [ -s "$candidates" ]; then
        e2e_verify_undo_recovery "$repo" "$row" "$candidates" "$recovered" || true
    fi
    if [ -s "$candidates" ]; then
        if [ ! -s "$recovered" ]; then
            cp "$candidates" "$missing"
        else
            awk '
                phase == 1 { sub(/\r$/, ""); if ($0 != "") rec[$0] = 1; next }
                phase == 2 { sub(/\r$/, ""); if ($0 != "" && !($0 in rec)) print $0 }
            ' phase=1 "$recovered" phase=2 "$candidates" > "$missing"
        fi
        local commit missing_count=0 first_missing=""
        while IFS= read -r commit; do
            [ -n "$commit" ] || continue
            [ -n "$first_missing" ] || first_missing="$commit"
            missing_count=$((missing_count + 1))
        done < "$missing"
        if [ "$missing_count" -gt 0 ]; then
            e2e_problem "$missing_count commit(s) are neither reachable from a Git ref nor recorded in the ord git mapping, shown as mapped in ord log, nor recovered in a scratch copy; first: $first_missing"
        fi
    fi
}

# Writes one line per file state Git can see: `I <blob> <path>` for each staged
# index entry and `W <blob> <path>` for each tracked or untracked, non-ignored
# working file (symlinks as their link text). Blob IDs come from Git, so
# attributes and core.autocrlf apply as they would for `git add`.
e2e_file_state_ledger() {
    local repo="$1"
    (
        set -o pipefail
        cd "$repo" || exit 1
        local tracked_paths=() untracked_paths=() all_paths=()
        local prev_path="" has_prev=0 entry meta path mode blob
        local ls_pid u_pid sort_pid hash_pid blob_line

        exec 3< <(git ls-files -s -z)
        ls_pid=$!
        exec 4< <(git ls-files -z -o --exclude-standard)
        u_pid=$!

        while IFS= read -r -d '' entry <&3; do
            meta="${entry%%$'\t'*}"
            path="${entry#*$'\t'}"
            read -r mode blob _ <<< "$meta"
            printf 'I %s %s\n' "$blob" "$path"
            if [ "$has_prev" -eq 0 ] || [ "$path" != "$prev_path" ]; then
                tracked_paths+=("$path")
                prev_path="$path"
                has_prev=1
            fi
        done
        exec 3<&-
        wait "$ls_pid" || { exec 4<&-; wait "$u_pid" || true; exit 1; }

        while IFS= read -r -d '' path <&4; do
            untracked_paths+=("$path")
        done
        exec 4<&-
        wait "$u_pid" || exit 1

        if [ "${#untracked_paths[@]}" -eq 0 ]; then
            [ "${#tracked_paths[@]}" -eq 0 ] || all_paths=("${tracked_paths[@]}")
        else
            exec 3< <(
                {
                    [ "${#tracked_paths[@]}" -eq 0 ] || printf '%s\0' "${tracked_paths[@]}"
                    printf '%s\0' "${untracked_paths[@]}"
                } | LC_ALL=C sort -zu
            )
            sort_pid=$!
            while IFS= read -r -d '' path <&3; do
                all_paths+=("$path")
            done
            exec 3<&-
            wait "$sort_pid" || exit 1
        fi

        local wt_paths=() wt_kinds=() reg_paths=() reg_blobs=()
        if [ "${#all_paths[@]}" -gt 0 ]; then
            for path in "${all_paths[@]}"; do
                if [ -L "$path" ]; then
                    wt_paths+=("$path")
                    wt_kinds+=("L")
                elif [ -f "$path" ]; then
                    wt_paths+=("$path")
                    if [[ "$path" == *$'\n'* ]]; then
                        wt_kinds+=("F1")
                    else
                        wt_kinds+=("F")
                        reg_paths+=("$path")
                    fi
                fi
            done
        fi

        if [ "${#reg_paths[@]}" -gt 0 ]; then
            exec 3< <(printf '%s\n' "${reg_paths[@]}" | git hash-object --stdin-paths)
            hash_pid=$!
            while IFS= read -r blob_line <&3; do
                reg_blobs+=("${blob_line%$'\r'}")
            done
            exec 3<&-
            wait "$hash_pid" || exit 1
            [ "${#reg_blobs[@]}" -eq "${#reg_paths[@]}" ] || exit 1
        fi

        local i reg_i=0
        for ((i = 0; i < ${#wt_paths[@]}; i++)); do
            path="${wt_paths[i]}"
            case "${wt_kinds[i]}" in
                L)
                    blob="$(printf '%s' "$(readlink -- "$path")" | git hash-object --stdin)" || exit 1
                    ;;
                F)
                    blob="${reg_blobs[reg_i]}"
                    reg_i=$((reg_i + 1))
                    ;;
                F1)
                    blob="$(git hash-object -- "$path")" || exit 1
                    ;;
            esac
            printf 'W %s %s\n' "$blob" "$path"
        done
    )
}

# Every object a later reader can still get a file state from: objects
# reachable from any Git ref (including refs/stash and refs/ord/), the index,
# the working files, and the trees of commits kept in the Repository (in the
# ord git mapping or proven by scratch undo recovery). Recovered commits are
# read from that copy because the original `.git` may have pruned them exactly
# as the scenario intended; mapped commits pruned without recovery are skipped
# here, so their file states count only if Git still holds them elsewhere.
e2e_retained_blobs() {
    local repo="$1" row="$2" out="$3"
    local reachable="$row/reachable-after" missing="$row/missing-commits" recovered="$row/recovered-commits"
    (
        set -o pipefail
        cd "$repo" || exit 1
        {
            git rev-list --objects --all | cut -d ' ' -f1 || exit 1
            # rev-list does not list submodule links, so read 160000 gitlinks in one batched log pass.
            git log --all --raw --no-abbrev --no-renames -m --root --format='' \
                | awk '$1 ~ /^:/ && $2 == "160000" { print $4 }' || exit 1
            awk '{ print $2 }' "$row/file-states-after-sync" || exit 1
            if [ -f "$row/commits-union" ]; then
                local reachable_in=/dev/null missing_in=/dev/null recovered_in=/dev/null
                local tag commit
                [ -f "$reachable" ] && reachable_in="$reachable"
                [ -f "$missing" ] && missing_in="$missing"
                [ -f "$recovered" ] && recovered_in="$recovered"
                awk '
                    src == "skip" { skip[$0] = 1; next }
                    src == "rec" { rec[$0] = 1; next }
                    $0 == "" || ($0 in skip) { next }
                    ($0 in rec) { print "R " $0; next }
                    { print "L " $0 }
                ' src=skip "$reachable_in" src=skip "$missing_in" src=rec "$recovered_in" src=union "$row/commits-union" \
                | while IFS=' ' read -r tag commit; do
                    if [ "$tag" = R ]; then
                        git -C "$row/recovery-copy" ls-tree -r --full-tree "$commit" | awk '{ print $3 }' || exit 1
                    else
                        git cat-file -e "$commit^{commit}" 2>/dev/null || continue
                        git ls-tree -r --full-tree "$commit" | awk '{ print $3 }' || exit 1
                    fi
                done || exit 1
            fi
        } | LC_ALL=C sort -u
    ) > "$out"
}

# Proves the file states of a rescue Revision named by an interrupted export
# marker through the public restore path. The original row is left alone: the
# restore runs in a scratch copy, and only the blob IDs visible there after the
# restore count as retained.
e2e_rescue_retained_blobs() {
    local repo="$1" row="$2" out="$3"
    local marker="$row/export-marker-before-sync" revision copy code
    : > "$out"
    [ -f "$marker" ] || return 0
    revision="$(sed -n 's/^rescue = //p' "$marker" | sed -n '1p')"
    [ -n "$revision" ] || return 0
    copy="$row/rescue-recovery-copy"
    if [ -e "$copy" ]; then
        e2e_note "scratch rescue-restore copy already exists: $copy"
        return 0
    fi
    if ! cp -a "$repo" "$copy"; then
        e2e_note "could not copy the repository for scratch rescue restore"
        return 0
    fi
    code="$(e2e_run_capture "$copy" "$row/rescue-restore.out" "$row/rescue-restore.err" "$E2E_ORD_BIN" restore --from "$revision")"
    if [ "$code" != 0 ]; then
        e2e_note "scratch rescue restore from $revision failed: $(e2e_first_line "$row/rescue-restore.err")"
        return 0
    fi
    if ! e2e_file_state_ledger "$copy" > "$row/rescue-file-states" 2>"$row/rescue-file-states.err"; then
        e2e_note "could not capture the scratch rescue-restore file-state ledger: $(e2e_first_line "$row/rescue-file-states.err")"
        return 0
    fi
    awk '{ print $2 }' "$row/rescue-file-states" | LC_ALL=C sort -u > "$out"
    e2e_note "scratch restore of rescue Revision $revision retained $(wc -l < "$out" | tr -d ' ') file state blob(s)"
}

e2e_filter_unretained_file_states() {
    local retained="$1" states="$2" out="$3"
    local retained_in=/dev/null
    [ -f "$retained" ] && retained_in="$retained"
    awk '
        src == "retained" { seen[$0] = 1; next }
        $2 == "" { next }
        !($2 in seen) { print }
    ' src=retained "$retained_in" src=states "$states" > "$out"
}

e2e_check_file_state_retention() {
    local repo="$1" row="$2" pre_fs_rc="${3:-}"
    local lost="$row/lost-file-states" kind blob path
    : > "$lost"
    if [ -n "$pre_fs_rc" ]; then
        if [ "$pre_fs_rc" != 0 ]; then
            e2e_problem "could not capture the post-sync file-state ledger: $(e2e_first_line "$row/file-states-after-sync.err")"
            return
        fi
    elif ! e2e_file_state_ledger "$repo" > "$row/file-states-after-sync" 2>"$row/file-states-after-sync.err"; then
        e2e_problem "could not capture the post-sync file-state ledger: $(e2e_first_line "$row/file-states-after-sync.err")"
        return
    fi
    if ! e2e_retained_blobs "$repo" "$row" "$row/retained-blobs" 2>"$row/retained-blobs.err"; then
        e2e_problem "could not enumerate retained Git objects after sync: $(e2e_first_line "$row/retained-blobs.err")"
        return
    fi
    cat "$row/file-states-before" "$row/file-states-after-steps" 2>/dev/null | LC_ALL=C sort -u > "$row/file-states-union"
    e2e_filter_unretained_file_states "$row/retained-blobs" "$row/file-states-union" "$lost"
    if [ -s "$lost" ]; then
        e2e_rescue_retained_blobs "$repo" "$row" "$row/rescue-retained-blobs"
        if [ -s "$row/rescue-retained-blobs" ]; then
            cp "$lost" "$row/lost-file-states-before-rescue"
            e2e_filter_unretained_file_states "$row/rescue-retained-blobs" "$row/lost-file-states-before-rescue" "$lost"
        fi
    fi
    if [ -s "$lost" ]; then
        read -r kind blob path < "$lost"
        e2e_problem "$(wc -l < "$lost" | tr -d ' ') file state(s) are in neither the working tree, the index, a Git ref, a commit kept in the Repository, nor a rescue Revision proven by scratch restore; first: $([ "$kind" = I ] && printf staged || printf working) $path ($blob)"
    fi
}

e2e_run_drift_row() {
    local line="$1" index="$2"
    local case_name expected steps row idx_pad repo remote code union result evidence states needs_remote=0
    local null_in="${E2E_NULL_INPUT:-/dev/null}"
    IFS=$'\t' read -r case_name expected steps <<< "$line"
    printf -v idx_pad '%03d' "$index"
    row="$E2E_WORK/rows/drift/$idx_pad-$case_name"
    repo="$row/colocated"
    remote="$row/remote.git"
    E2E_ROW_PROBLEMS=()
    E2E_ROW_NOTES=()

    if e2e_needs_remote "$case_name" "" "$steps"; then
        needs_remote=1
    fi

    [ -d "$row" ] || mkdir -p "$row" || e2e_problem "could not create row directory $row"
    if ! e2e_prepare_drift_repo "$row" "$needs_remote" >"$row/prepare.log" 2>&1; then
        e2e_problem "fixture setup failed"
    else
        if [ -n "${E2E_BASE_COLOCATED_COMMITS:-}" ] && [ -f "$E2E_BASE_COLOCATED_COMMITS" ]; then
            cp "$E2E_BASE_COLOCATED_COMMITS" "$row/commits-before" || e2e_problem "could not copy cached pre-drift commit ledger"
        else
            e2e_collect_commit_ledger "$repo" "$row/commits-before"
        fi
        if [ -n "${E2E_BASE_COLOCATED_FILE_STATES:-}" ] && [ -f "$E2E_BASE_COLOCATED_FILE_STATES" ]; then
            cp "$E2E_BASE_COLOCATED_FILE_STATES" "$row/file-states-before" || e2e_problem "could not copy cached pre-drift file-state ledger"
        else
            e2e_file_state_ledger "$repo" > "$row/file-states-before" 2>"$row/file-states-before.err" || e2e_problem "could not capture the pre-drift file-state ledger"
        fi
        code="$(e2e_run_eval "$repo" "$steps" "$row/steps.out" "$row/steps.err" "$remote" "$row" "")"
        [ "$code" = 0 ] || e2e_problem "drift steps exited $code: $(e2e_first_line "$row/steps.err")"

        local pid_cl pid_fs fs_rc=0
        e2e_collect_commit_ledger "$repo" "$row/commits-after-steps" <"$null_in" & pid_cl=$!
        e2e_file_state_ledger "$repo" <"$null_in" > "$row/file-states-after-steps" 2>"$row/file-states-after-steps.err" & pid_fs=$!
        wait "$pid_cl" || true
        wait "$pid_fs" || fs_rc=$?
        {
            cat "$row/commits-before"
            cat "$row/commits-after-steps"
            [ ! -f "$row/commits-explicit" ] || cat "$row/commits-explicit"
        } | LC_ALL=C sort -u > "$row/commits-union"
        union="$row/commits-union"
        [ "$fs_rc" -eq 0 ] || e2e_problem "could not capture the post-drift file-state ledger"
        if [ -f "$repo/.ord/git/export-pending" ] && ! cp "$repo/.ord/git/export-pending" "$row/export-marker-before-sync"; then
            e2e_problem "could not preserve the pre-recovery export marker"
        fi

        code="$(e2e_run_capture "$repo" "$row/ord-sync.out" "$row/ord-sync.err" "$E2E_ORD_BIN" git sync)"
        if [ "$code" != 0 ]; then
            e2e_problem "ord git sync failed after the drift case (import may be unavailable until task 6.1 lands): $(e2e_first_line "$row/ord-sync.err")"
        fi

        local verify_rc=0 fsck_rc=0 reach_rc=0 map_rc=0 log_rc=0 fs_sync_rc=0
        local pid_v pid_f pid_r pid_m pid_l pid_s
        (cd "$repo" || exit 99; exec "$E2E_ORD_BIN" verify) <"$null_in" >"$row/ord-verify.out" 2>"$row/ord-verify.err" & pid_v=$!
        (cd "$repo" || exit 99; git fsck --strict) <"$null_in" >"$row/git-fsck.out" 2>"$row/git-fsck.err" & pid_f=$!
        e2e_reachable_commits "$repo" "$row/reachable-after" <"$null_in" & pid_r=$!
        (cd "$repo" || exit 99; exec "$E2E_ORD_BIN" git mapping) <"$null_in" >"$row/ord-mapping-after" 2>"$row/ord-mapping.err" & pid_m=$!
        (cd "$repo" || exit 99; exec "$E2E_ORD_BIN" log) <"$null_in" >"$row/ord-log-after" 2>"$row/ord-log.err" & pid_l=$!
        e2e_file_state_ledger "$repo" <"$null_in" >"$row/file-states-after-sync" 2>"$row/file-states-after-sync.err" & pid_s=$!
        wait "$pid_v" || verify_rc=$?
        wait "$pid_f" || fsck_rc=$?
        wait "$pid_r" || reach_rc=$?
        wait "$pid_m" || map_rc=$?
        wait "$pid_l" || log_rc=$?
        wait "$pid_s" || fs_sync_rc=$?

        [ "$verify_rc" = 0 ] || e2e_problem "ord verify failed: $(e2e_first_line "$row/ord-verify.err")"
        [ "$fsck_rc" = 0 ] || e2e_problem "git fsck --strict failed: $(e2e_first_line "$row/git-fsck.err")"
        e2e_check_commit_retention "$repo" "$union" "$row" "$case_name" "$reach_rc" "$map_rc" "$log_rc"
        e2e_check_file_state_retention "$repo" "$row" "$fs_sync_rc"
    fi

    local row_status record
    if [ "${#E2E_ROW_PROBLEMS[@]}" -eq 0 ]; then
        result='pass'
        states="$(wc -l < "$row/file-states-union" 2>/dev/null | tr -d ' ')"
        evidence="commit ledger retained; all $states working and staged file states from before and after the drift retained; ord verify and git fsck --strict passed"
        row_status=ok
    else
        result='failure'
        evidence="$(e2e_join_problems)"
        row_status=fail
        E2E_DRIFT_FAILURES=$((E2E_DRIFT_FAILURES + 1))
    fi
    record="$case_name|$expected|$result|$evidence"
    printf '%s\n' "$record" > "$row/result.line"
    printf '%s\n' "$row_status" > "$row/result.status"
    E2E_DRIFT_RESULTS+=("$record")
}

e2e_run_drift_matrix() {
    local drift_file line case_name expected idx_pad index=0 jobs="${E2E_JOBS:-1}"
    local planned_lines=() planned_cases=() planned_expected=() planned_rows=()
    drift_file="$(e2e_drift_file)"
    while IFS= read -r line; do
        case "$line" in
            case$'\t'expected$'\t'steps) continue ;;
        esac
        index=$((index + 1))
        case_name="${line%%$'\t'*}"
        local rest="${line#*$'\t'}"
        expected="${rest%%$'\t'*}"
        printf -v idx_pad '%03d' "$index"
        planned_lines+=("$line")
        planned_cases+=("$case_name")
        planned_expected+=("$expected")
        planned_rows+=("$E2E_WORK/rows/drift/$idx_pad-$case_name")
    done < "$drift_file"

    [ "${#planned_rows[@]}" -eq 0 ] || mkdir -p "${planned_rows[@]}"

    local i row_index
    if [ "$jobs" -le 1 ]; then
        for ((i = 0; i < ${#planned_lines[@]}; i++)); do
            row_index=$((i + 1))
            e2e_log "drift row $row_index: ${planned_cases[i]}"
            e2e_run_drift_row "${planned_lines[i]}" "$row_index"
        done
        return 0
    fi

    for ((i = 0; i < ${#planned_lines[@]}; i++)); do
        row_index=$((i + 1))
        e2e_wait_for_worker_slot "$jobs"
        e2e_log "drift row $row_index: ${planned_cases[i]}"
        (
            trap - EXIT INT TERM
            E2E_ACTIVE_PIDS=()
            e2e_run_drift_row "${planned_lines[i]}" "$row_index"
        ) &
        E2E_ACTIVE_PIDS+=("$!")
    done
    e2e_wait_all_workers

    local row result_line row_status
    for ((i = 0; i < ${#planned_rows[@]}; i++)); do
        row="${planned_rows[i]}"
        if [ -f "$row/result.line" ] && [ -f "$row/result.status" ]; then
            IFS= read -r result_line < "$row/result.line"
            IFS= read -r row_status < "$row/result.status"
            E2E_DRIFT_RESULTS+=("$result_line")
            if [ "$row_status" != ok ]; then
                E2E_DRIFT_FAILURES=$((E2E_DRIFT_FAILURES + 1))
            fi
        else
            E2E_DRIFT_RESULTS+=("${planned_cases[i]}|${planned_expected[i]}|failure|worker exited abnormally before writing row result")
            E2E_DRIFT_FAILURES=$((E2E_DRIFT_FAILURES + 1))
        fi
    done
}
