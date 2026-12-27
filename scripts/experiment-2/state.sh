# shellcheck shell=bash
# File manifest and repository state capture helpers sourced by
# scripts/experiment-2/lib.sh. Kept in a dedicated module to avoid subshell and
# process-substitution forks while staying within the file-size ratchet.

# Sorts E2E_SORT_ITEMS in-place in LC_ALL=C byte order without forking `sort`
# for typical repository sizes.
e2e_sort_items_c() {
    local LC_ALL=C
    local n="${#E2E_SORT_ITEMS[@]}" i j key
    for ((i = 1; i < n; i++)); do
        key="${E2E_SORT_ITEMS[i]}"
        j=$((i - 1))
        while [ "$j" -ge 0 ] && [[ "${E2E_SORT_ITEMS[j]}" > "$key" ]]; do
            E2E_SORT_ITEMS[j + 1]="${E2E_SORT_ITEMS[j]}"
            j=$((j - 1))
        done
        E2E_SORT_ITEMS[j + 1]="$key"
    done
}

# Scans $1 without changing directory or opening process substitutions.
# Populates E2E_SCAN_PATHS, E2E_SCAN_RELS, E2E_SCAN_KINDS, E2E_SCAN_TARGETS,
# E2E_SCAN_REG_PATHS, and E2E_SCAN_MODES.
e2e_file_manifest_scan() {
    local root="$1" tmp_base="$2"
    local root_prefix="${root%/}" strip_prefix
    [ -n "$root_prefix" ] || root_prefix="/"
    if [ "$root_prefix" = "/" ]; then
        strip_prefix="/"
    else
        strip_prefix="$root_prefix/"
    fi

    E2E_SCAN_PATHS=()
    E2E_SCAN_RELS=()
    E2E_SCAN_KINDS=()
    E2E_SCAN_TARGETS=()
    E2E_SCAN_REG_PATHS=()
    E2E_SCAN_MODES=()
    E2E_SORT_ITEMS=()

    local tmp_find="$tmp_base.find" tmp_sorted="$tmp_base.sorted"
    local rec path local_rel rest ftype fmode ftarget

    if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
        find "$root_prefix" \( -name .git -o -name .ord \) -prune -o -printf '%p\t%y\t%m\t%l\0' >"$tmp_find" 2>/dev/null || true
    else
        find "$root_prefix" \( -name .git -o -name .ord \) -prune -o -print0 >"$tmp_find" 2>/dev/null || true
    fi

    if [ -s "$tmp_find" ]; then
        while IFS= read -r -d '' rec; do
            E2E_SORT_ITEMS+=("$rec")
        done <"$tmp_find"

        if [ "${#E2E_SORT_ITEMS[@]}" -gt 256 ]; then
            LC_ALL=C sort -z "$tmp_find" >"$tmp_sorted"
            E2E_SORT_ITEMS=()
            while IFS= read -r -d '' rec; do
                E2E_SORT_ITEMS+=("$rec")
            done <"$tmp_sorted"
        elif [ "${#E2E_SORT_ITEMS[@]}" -gt 1 ]; then
            e2e_sort_items_c
        fi
    fi

    if [ "${#E2E_SORT_ITEMS[@]}" -eq 0 ]; then
        return 0
    fi

    if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
        for rec in "${E2E_SORT_ITEMS[@]}"; do
            rec="${rec%$'\r'}"
            path="${rec%%$'\t'*}"
            [ "$path" = "$root_prefix" ] && continue
            local_rel="${path#"$strip_prefix"}"
            rest="${rec#*$'\t'}"
            ftype="${rest%%$'\t'*}"
            rest="${rest#*$'\t'}"
            fmode="${rest%%$'\t'*}"
            ftarget="${rest#*$'\t'}"
            E2E_SCAN_RELS+=("$local_rel")
            case "$ftype" in
                l)
                    E2E_SCAN_KINDS+=("L")
                    E2E_SCAN_TARGETS+=("${ftarget%$'\r'}")
                    ;;
                f)
                    E2E_SCAN_KINDS+=("F")
                    E2E_SCAN_TARGETS+=("")
                    E2E_SCAN_REG_PATHS+=("$path")
                    E2E_SCAN_MODES+=("${fmode%$'\r'}")
                    ;;
                d)
                    E2E_SCAN_KINDS+=("D")
                    E2E_SCAN_TARGETS+=("")
                    ;;
                *)
                    E2E_SCAN_KINDS+=("O")
                    E2E_SCAN_TARGETS+=("")
                    ;;
            esac
        done
    else
        for path in "${E2E_SORT_ITEMS[@]}"; do
            [ "$path" = "$root_prefix" ] && continue
            local_rel="${path#"$strip_prefix"}"
            E2E_SCAN_PATHS+=("$path")
            E2E_SCAN_RELS+=("$local_rel")
            if [ -L "$path" ]; then
                E2E_SCAN_KINDS+=("L")
            elif [ -f "$path" ]; then
                E2E_SCAN_KINDS+=("F")
                E2E_SCAN_REG_PATHS+=("$path")
            elif [ -d "$path" ]; then
                E2E_SCAN_KINDS+=("D")
            else
                E2E_SCAN_KINDS+=("O")
            fi
        done
    fi
}

# Batches stat (when E2E_FIND_HAS_PRINTF!=1) and sha256sum over E2E_HASH_PATHS,
# populating E2E_HASH_MODES (when needed) and E2E_HASH_DIGESTS.
e2e_file_manifest_hash_batch() {
    local tmp_base="$1" need_stat="$2"
    local reg_count="${#E2E_HASH_PATHS[@]}"
    E2E_HASH_MODES=()
    E2E_HASH_DIGESTS=()
    [ "$reg_count" -gt 0 ] || return 0

    local tmp_stat="$tmp_base.stat" tmp_hash="$tmp_base.sha"
    local chunk_size=500 offset=0 chunk_end chunk_len line p m h
    local chunk=() chunk_modes=() chunk_hashes=()

    while [ "$offset" -lt "$reg_count" ]; do
        chunk_end=$((offset + chunk_size))
        if [ "$chunk_end" -gt "$reg_count" ]; then
            chunk_end="$reg_count"
        fi
        chunk_len=$((chunk_end - offset))
        chunk=("${E2E_HASH_PATHS[@]:offset:chunk_len}")

        if [ "$need_stat" = "1" ]; then
            chunk_modes=()
            stat -c '%a' -- "${chunk[@]}" >"$tmp_stat" 2>/dev/null || true
            while IFS= read -r line; do
                chunk_modes+=("${line%$'\r'}")
            done <"$tmp_stat"
            if [ "${#chunk_modes[@]}" -ne "$chunk_len" ]; then
                chunk_modes=()
                for p in "${chunk[@]}"; do
                    m="$(stat -c '%a' -- "$p" 2>/dev/null || printf '?')" || return 1
                    chunk_modes+=("${m%$'\r'}")
                done
            fi
            E2E_HASH_MODES+=("${chunk_modes[@]}")
        fi

        chunk_hashes=()
        sha256sum -- "${chunk[@]}" >"$tmp_hash" 2>/dev/null || true
        while IFS= read -r line; do
            line="${line%$'\r'}"
            chunk_hashes+=("${line%% *}")
        done <"$tmp_hash"
        if [ "${#chunk_hashes[@]}" -ne "$chunk_len" ]; then
            chunk_hashes=()
            for p in "${chunk[@]}"; do
                h="$(sha256sum -- "$p" 2>/dev/null | awk 'NR == 1 { print $1 }')" || return 1
                chunk_hashes+=("$h")
            done
        fi
        E2E_HASH_DIGESTS+=("${chunk_hashes[@]}")

        offset="$chunk_end"
    done
}

# Emits manifest lines from E2E_EMIT_* arrays using reg_offset into
# E2E_HASH_DIGESTS (and E2E_HASH_MODES when E2E_FIND_HAS_PRINTF!=1).
e2e_file_manifest_emit() {
    local reg_offset="$1"
    local i reg_i=0 kind target mode_val
    for ((i = 0; i < ${#E2E_EMIT_RELS[@]}; i++)); do
        kind="${E2E_EMIT_KINDS[i]}"
        case "$kind" in
            L)
                if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
                    target="${E2E_EMIT_TARGETS[i]}"
                else
                    target="$(readlink "${E2E_EMIT_PATHS[i]}")" || return 1
                fi
                printf 'L %s -> %s\n' "${E2E_EMIT_RELS[i]}" "$target"
                ;;
            F)
                if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
                    mode_val="${E2E_EMIT_MODES[reg_i]}"
                else
                    mode_val="${E2E_HASH_MODES[reg_offset + reg_i]}"
                fi
                printf 'F %s %s %s\n' "$mode_val" "${E2E_HASH_DIGESTS[reg_offset + reg_i]}" "${E2E_EMIT_RELS[i]}"
                reg_i=$((reg_i + 1))
                ;;
            D)
                printf 'D %s\n' "${E2E_EMIT_RELS[i]}"
                ;;
            *)
                printf 'O %s\n' "${E2E_EMIT_RELS[i]}"
                ;;
        esac
    done
}

e2e_file_manifest() {
    local root="$1" tmp_base="${2:-}" cleanup_tmp=0
    e2e_probe_find_printf
    if [ -z "$tmp_base" ]; then
        if [ -n "${E2E_WORK:-}" ] && [ -d "$E2E_WORK" ]; then
            tmp_base="$E2E_WORK/.manifest-${BASHPID:-$$}"
        else
            tmp_base="${TMPDIR:-/tmp}/.e2e-manifest-${BASHPID:-$$}"
            cleanup_tmp=1
        fi
    fi

    local rc=0 need_stat=0
    [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] || need_stat=1

    e2e_file_manifest_scan "$root" "$tmp_base" || rc=$?
    if [ "$rc" -eq 0 ]; then
        E2E_HASH_PATHS=()
        if [ "${#E2E_SCAN_REG_PATHS[@]}" -gt 0 ]; then
            E2E_HASH_PATHS=("${E2E_SCAN_REG_PATHS[@]}")
        fi
        e2e_file_manifest_hash_batch "$tmp_base" "$need_stat" || rc=$?
    fi
    if [ "$rc" -eq 0 ]; then
        E2E_EMIT_PATHS=()
        E2E_EMIT_RELS=()
        E2E_EMIT_KINDS=()
        E2E_EMIT_TARGETS=()
        E2E_EMIT_MODES=()
        [ "${#E2E_SCAN_PATHS[@]}" -eq 0 ] || E2E_EMIT_PATHS=("${E2E_SCAN_PATHS[@]}")
        [ "${#E2E_SCAN_RELS[@]}" -eq 0 ] || E2E_EMIT_RELS=("${E2E_SCAN_RELS[@]}")
        [ "${#E2E_SCAN_KINDS[@]}" -eq 0 ] || E2E_EMIT_KINDS=("${E2E_SCAN_KINDS[@]}")
        [ "${#E2E_SCAN_TARGETS[@]}" -eq 0 ] || E2E_EMIT_TARGETS=("${E2E_SCAN_TARGETS[@]}")
        [ "${#E2E_SCAN_MODES[@]}" -eq 0 ] || E2E_EMIT_MODES=("${E2E_SCAN_MODES[@]}")
        e2e_file_manifest_emit 0 || rc=$?
    fi
    if [ "$cleanup_tmp" -eq 1 ]; then
        rm -f "$tmp_base.find" "$tmp_base.sorted" "$tmp_base.stat" "$tmp_base.sha"
    fi
    return "$rc"
}

e2e_capture_git_state_header() {
    local repo="$1"
    [ -d "$repo" ] || return 1

    local refs_out="" refs_ok=0
    if [ "${E2E_GIT_FOR_EACH_REF_EXCLUDE:-0}" = "1" ]; then
        if refs_out="$(git -C "$repo" for-each-ref --exclude='refs/ord/*' --format='%(refname) %(objectname) %(objecttype)' 2>/dev/null)"; then
            refs_ok=1
        else
            refs_out=""
        fi
    else
        local raw_refs="" rline
        if raw_refs="$(git -C "$repo" for-each-ref --format='%(refname) %(objectname) %(objecttype)' 2>/dev/null)"; then
            refs_ok=1
            if [ -n "$raw_refs" ]; then
                while IFS= read -r rline; do
                    case "$rline" in
                        refs/ord/*) continue ;;
                    esac
                    refs_out+="$rline"$'\n'
                done <<< "$raw_refs"
                refs_out="${refs_out%$'\n'}"
            fi
        fi
    fi

    local head_oid="" head_ref="" head_resolved=0
    if [ "$refs_ok" -eq 1 ] && [ -f "$repo/.git/HEAD" ]; then
        local head_file=""
        if IFS= read -r head_file < "$repo/.git/HEAD" 2>/dev/null; then
            head_file="${head_file%$'\r'}"
            case "$head_file" in
                'ref: refs/ord/'*)
                    # Excluded from refs_out; resolve via git rev-parse below.
                    ;;
                'ref: refs/'*)
                    head_ref="${head_file#ref: }"
                    local refs_padded=$'\n'"$refs_out"$'\n'
                    if [[ "$refs_padded" == *$'\n'"$head_ref "* ]]; then
                        local rest="${refs_padded#*$'\n'"$head_ref "}"
                        rest="${rest%%$'\n'*}"
                        head_oid="${rest%% *}"
                        head_oid="${head_oid%$'\r'}"
                    else
                        head_oid='<no-head>'
                    fi
                    head_resolved=1
                    ;;
                *)
                    if [[ "$head_file" =~ ^[0-9a-f]{40}$ ]] || [[ "$head_file" =~ ^[0-9a-f]{64}$ ]]; then
                        head_ref='<detached-or-unborn>'
                        head_oid="$head_file"
                        head_resolved=1
                    fi
                    ;;
            esac
        fi
    fi

    if [ "$head_resolved" -eq 0 ]; then
        local head_out
        if head_out="$(git -C "$repo" rev-parse HEAD --symbolic-full-name HEAD 2>/dev/null)" && [ "$head_out" != "${head_out#*$'\n'}" ]; then
            head_oid="${head_out%%$'\n'*}"
            head_ref="${head_out#*$'\n'}"
            head_oid="${head_oid%$'\r'}"
            head_ref="${head_ref%$'\r'}"
            if [ -z "$head_ref" ] || [ "$head_ref" = "HEAD" ]; then
                head_ref='<detached-or-unborn>'
            fi
        else
            head_ref="$(git -C "$repo" symbolic-ref -q HEAD 2>/dev/null)" || head_ref='<detached-or-unborn>'
            head_ref="${head_ref%$'\r'}"
            head_oid='<no-head>'
        fi
    fi

    printf '[head]\n%s\n%s\n' "$head_ref" "$head_oid"

    printf '[refs]\n'
    if [ -n "$refs_out" ]; then
        printf '%s\n' "$refs_out"
    fi

    local ls_out index_stage="" index_tags="" ls_line
    ls_out="$(git -C "$repo" ls-files --stage -t)" || return 1
    if [ -n "$ls_out" ]; then
        while IFS= read -r ls_line; do
            ls_line="${ls_line%$'\r'}"
            index_stage+="${ls_line#* }"$'\n'
            index_tags+="${ls_line%% *} ${ls_line#*$'\t'}"$'\n'
        done <<< "$ls_out"
    fi
    printf '[index]\n%s[index-tags]\n%s[files]\n' "$index_stage" "$index_tags"
}

e2e_capture_state() {
    local repo="$1" out="$2"
    e2e_probe_git_for_each_ref_exclude "$repo"
    e2e_probe_find_printf
    {
        e2e_capture_git_state_header "$repo" || return 1
        e2e_file_manifest "$repo" "$out.tmp" || return 1
    } >"$out" 2>"$out.err"
}

# Captures state for a colocated/plain repository pair while batching sha256sum
# (and stat in non-GNU find mode) across both sides in a single pass.
e2e_capture_state_pair() {
    local repo_a="$1" out_a="$2" repo_b="$3" out_b="$4"
    e2e_probe_git_for_each_ref_exclude "$repo_a"
    e2e_probe_find_printf

    e2e_capture_git_state_header "$repo_a" >"$out_a" 2>"$out_a.err" || return 1
    e2e_capture_git_state_header "$repo_b" >"$out_b" 2>"$out_b.err" || return 1

    local need_stat=0
    [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] || need_stat=1

    e2e_file_manifest_scan "$repo_a" "$out_a.tmp" 2>>"$out_a.err" || return 1
    local a_paths=() a_rels=() a_kinds=() a_targets=() a_modes=()
    local a_reg_count="${#E2E_SCAN_REG_PATHS[@]}"
    [ "${#E2E_SCAN_PATHS[@]}" -eq 0 ] || a_paths=("${E2E_SCAN_PATHS[@]}")
    [ "${#E2E_SCAN_RELS[@]}" -eq 0 ] || a_rels=("${E2E_SCAN_RELS[@]}")
    [ "${#E2E_SCAN_KINDS[@]}" -eq 0 ] || a_kinds=("${E2E_SCAN_KINDS[@]}")
    [ "${#E2E_SCAN_TARGETS[@]}" -eq 0 ] || a_targets=("${E2E_SCAN_TARGETS[@]}")
    [ "${#E2E_SCAN_MODES[@]}" -eq 0 ] || a_modes=("${E2E_SCAN_MODES[@]}")
    E2E_HASH_PATHS=()
    [ "$a_reg_count" -eq 0 ] || E2E_HASH_PATHS=("${E2E_SCAN_REG_PATHS[@]}")

    e2e_file_manifest_scan "$repo_b" "$out_b.tmp" 2>>"$out_b.err" || return 1
    local b_paths=() b_rels=() b_kinds=() b_targets=() b_modes=()
    [ "${#E2E_SCAN_PATHS[@]}" -eq 0 ] || b_paths=("${E2E_SCAN_PATHS[@]}")
    [ "${#E2E_SCAN_RELS[@]}" -eq 0 ] || b_rels=("${E2E_SCAN_RELS[@]}")
    [ "${#E2E_SCAN_KINDS[@]}" -eq 0 ] || b_kinds=("${E2E_SCAN_KINDS[@]}")
    [ "${#E2E_SCAN_TARGETS[@]}" -eq 0 ] || b_targets=("${E2E_SCAN_TARGETS[@]}")
    [ "${#E2E_SCAN_MODES[@]}" -eq 0 ] || b_modes=("${E2E_SCAN_MODES[@]}")
    [ "${#E2E_SCAN_REG_PATHS[@]}" -eq 0 ] || E2E_HASH_PATHS+=("${E2E_SCAN_REG_PATHS[@]}")

    e2e_file_manifest_hash_batch "$out_a.pair" "$need_stat" 2>>"$out_a.err" || return 1

    E2E_EMIT_PATHS=()
    E2E_EMIT_RELS=()
    E2E_EMIT_KINDS=()
    E2E_EMIT_TARGETS=()
    E2E_EMIT_MODES=()
    [ "${#a_paths[@]}" -eq 0 ] || E2E_EMIT_PATHS=("${a_paths[@]}")
    [ "${#a_rels[@]}" -eq 0 ] || E2E_EMIT_RELS=("${a_rels[@]}")
    [ "${#a_kinds[@]}" -eq 0 ] || E2E_EMIT_KINDS=("${a_kinds[@]}")
    [ "${#a_targets[@]}" -eq 0 ] || E2E_EMIT_TARGETS=("${a_targets[@]}")
    [ "${#a_modes[@]}" -eq 0 ] || E2E_EMIT_MODES=("${a_modes[@]}")
    e2e_file_manifest_emit 0 >>"$out_a" 2>>"$out_a.err" || return 1

    E2E_EMIT_PATHS=()
    E2E_EMIT_RELS=()
    E2E_EMIT_KINDS=()
    E2E_EMIT_TARGETS=()
    E2E_EMIT_MODES=()
    [ "${#b_paths[@]}" -eq 0 ] || E2E_EMIT_PATHS=("${b_paths[@]}")
    [ "${#b_rels[@]}" -eq 0 ] || E2E_EMIT_RELS=("${b_rels[@]}")
    [ "${#b_kinds[@]}" -eq 0 ] || E2E_EMIT_KINDS=("${b_kinds[@]}")
    [ "${#b_targets[@]}" -eq 0 ] || E2E_EMIT_TARGETS=("${b_targets[@]}")
    [ "${#b_modes[@]}" -eq 0 ] || E2E_EMIT_MODES=("${b_modes[@]}")
    e2e_file_manifest_emit "$a_reg_count" >>"$out_b" 2>>"$out_b.err" || return 1
}
