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

# Sorts E2E_SORT_ITEMS in-place in LC_ALL=C byte order, using e2e_sort_items_c
# for <=256 entries and falling back to `LC_ALL=C sort -z` above 256 entries.
e2e_sort_records_c() {
    local tmp_base="$1" src_file="${2:-}"
    local n="${#E2E_SORT_ITEMS[@]}"
    if [ "$n" -gt 256 ]; then
        local tmp_in="$src_file" tmp_sorted="$tmp_base.sorted" rec
        if [ -z "$tmp_in" ]; then
            tmp_in="$tmp_base.unsorted"
            printf '%s\0' "${E2E_SORT_ITEMS[@]}" >"$tmp_in"
        fi
        LC_ALL=C sort -z "$tmp_in" >"$tmp_sorted"
        E2E_SORT_ITEMS=()
        while IFS= read -r -d '' rec; do
            E2E_SORT_ITEMS+=("$rec")
        done <"$tmp_sorted"
    elif [ "$n" -gt 1 ]; then
        e2e_sort_items_c
    fi
}

# Returns 0 when $1 and $2 are distinct, have no trailing slash, and neither is
# a directory prefix of the other.
e2e_paths_disjoint() {
    local a="$1" b="$2"
    [ -n "$a" ] && [ -n "$b" ] || return 1
    case "$a" in */) return 1 ;; esac
    case "$b" in */) return 1 ;; esac
    [ "$a" != "$b" ] || return 1
    case "$a/" in
        "$b/"*) return 1 ;;
    esac
    case "$b/" in
        "$a/"*) return 1 ;;
    esac
    return 0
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

    local tmp_find="$tmp_base.find"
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
        e2e_sort_records_c "$tmp_base" "$tmp_find"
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

# Emits manifest lines directly from E2E_SCAN_* arrays using reg_offset into
# E2E_HASH_DIGESTS (and E2E_HASH_MODES when E2E_FIND_HAS_PRINTF!=1).
e2e_file_manifest_emit() {
    local reg_offset="$1"
    local i reg_i=0 kind target mode_val
    for ((i = 0; i < ${#E2E_SCAN_RELS[@]}; i++)); do
        kind="${E2E_SCAN_KINDS[i]}"
        case "$kind" in
            L)
                if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
                    target="${E2E_SCAN_TARGETS[i]}"
                else
                    target="$(readlink "${E2E_SCAN_PATHS[i]}")" || return 1
                fi
                printf 'L %s -> %s\n' "${E2E_SCAN_RELS[i]}" "$target"
                ;;
            F)
                if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
                    mode_val="${E2E_SCAN_MODES[reg_i]}"
                else
                    mode_val="${E2E_HASH_MODES[reg_offset + reg_i]}"
                fi
                printf 'F %s %s %s\n' "$mode_val" "${E2E_HASH_DIGESTS[reg_offset + reg_i]}" "${E2E_SCAN_RELS[i]}"
                reg_i=$((reg_i + 1))
                ;;
            D)
                printf 'D %s\n' "${E2E_SCAN_RELS[i]}"
                ;;
            *)
                printf 'O %s\n' "${E2E_SCAN_RELS[i]}"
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
        e2e_file_manifest_emit 0 || rc=$?
    fi
    if [ "$cleanup_tmp" -eq 1 ]; then
        rm -f "$tmp_base.find" "$tmp_base.sorted" "$tmp_base.unsorted" "$tmp_base.stat" "$tmp_base.sha"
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

# Captures state for a colocated/plain repository pair while batching find
# (when GNU -printf is available and paths do not overlap) and sha256sum
# (and stat in non-GNU find mode) across both sides in a single pass.
e2e_capture_state_pair() {
    local repo_a="$1" out_a="$2" repo_b="$3" out_b="$4"
    e2e_probe_git_for_each_ref_exclude "$repo_a"
    e2e_probe_find_printf

    e2e_capture_git_state_header "$repo_a" >"$out_a" 2>"$out_a.err" || return 1
    e2e_capture_git_state_header "$repo_b" >"$out_b" 2>"$out_b.err" || return 1

    if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] && e2e_paths_disjoint "$repo_a" "$repo_b"; then
        local strip_a="$repo_a/" strip_b="$repo_b/"
        local tmp_find="$out_a.pair.find"
        local rec path rest ftype fmode ftarget
        local b_recs=()
        E2E_SORT_ITEMS=()
        E2E_HASH_PATHS=()

        find "$repo_a" "$repo_b" \( -name .git -o -name .ord \) -prune -o -printf '%p\t%y\t%m\t%l\0' >"$tmp_find" 2>/dev/null || true

        if [ -s "$tmp_find" ]; then
            while IFS= read -r -d '' rec; do
                rec="${rec%$'\r'}"
                path="${rec%%$'\t'*}"
                case "$path" in
                    "$strip_a"*) E2E_SORT_ITEMS+=("$rec") ;;
                    "$strip_b"*) b_recs+=("$rec") ;;
                esac
            done <"$tmp_find"
        fi

        local a_rels=() a_kinds=() a_targets=() a_modes=()
        if [ "${#E2E_SORT_ITEMS[@]}" -gt 0 ]; then
            e2e_sort_records_c "$out_a.tmp"
            for rec in "${E2E_SORT_ITEMS[@]}"; do
                path="${rec%%$'\t'*}"
                rest="${rec#*$'\t'}"
                ftype="${rest%%$'\t'*}"
                rest="${rest#*$'\t'}"
                fmode="${rest%%$'\t'*}"
                ftarget="${rest#*$'\t'}"
                a_rels+=("${path#"$strip_a"}")
                case "$ftype" in
                    l)
                        a_kinds+=("L")
                        a_targets+=("${ftarget%$'\r'}")
                        ;;
                    f)
                        a_kinds+=("F")
                        a_targets+=("")
                        E2E_HASH_PATHS+=("$path")
                        a_modes+=("${fmode%$'\r'}")
                        ;;
                    d)
                        a_kinds+=("D")
                        a_targets+=("")
                        ;;
                    *)
                        a_kinds+=("O")
                        a_targets+=("")
                        ;;
                esac
            done
        fi
        local a_reg_count="${#E2E_HASH_PATHS[@]}"

        local b_rels=() b_kinds=() b_targets=() b_modes=()
        E2E_SORT_ITEMS=()
        if [ "${#b_recs[@]}" -gt 0 ]; then
            E2E_SORT_ITEMS=("${b_recs[@]}")
            e2e_sort_records_c "$out_b.tmp"
            for rec in "${E2E_SORT_ITEMS[@]}"; do
                path="${rec%%$'\t'*}"
                rest="${rec#*$'\t'}"
                ftype="${rest%%$'\t'*}"
                rest="${rest#*$'\t'}"
                fmode="${rest%%$'\t'*}"
                ftarget="${rest#*$'\t'}"
                b_rels+=("${path#"$strip_b"}")
                case "$ftype" in
                    l)
                        b_kinds+=("L")
                        b_targets+=("${ftarget%$'\r'}")
                        ;;
                    f)
                        b_kinds+=("F")
                        b_targets+=("")
                        E2E_HASH_PATHS+=("$path")
                        b_modes+=("${fmode%$'\r'}")
                        ;;
                    d)
                        b_kinds+=("D")
                        b_targets+=("")
                        ;;
                    *)
                        b_kinds+=("O")
                        b_targets+=("")
                        ;;
                esac
            done
        fi

        e2e_file_manifest_hash_batch "$out_a.pair" 0 2>>"$out_a.err" || return 1

        local i reg_i
        if [ "${#a_rels[@]}" -gt 0 ]; then
            reg_i=0
            {
                for ((i = 0; i < ${#a_rels[@]}; i++)); do
                    case "${a_kinds[i]}" in
                        L) printf 'L %s -> %s\n' "${a_rels[i]}" "${a_targets[i]}" ;;
                        F)
                            printf 'F %s %s %s\n' "${a_modes[reg_i]}" "${E2E_HASH_DIGESTS[reg_i]}" "${a_rels[i]}"
                            reg_i=$((reg_i + 1))
                            ;;
                        D) printf 'D %s\n' "${a_rels[i]}" ;;
                        *) printf 'O %s\n' "${a_rels[i]}" ;;
                    esac
                done
            } >>"$out_a" 2>>"$out_a.err"
        fi

        if [ "${#b_rels[@]}" -gt 0 ]; then
            reg_i=0
            {
                for ((i = 0; i < ${#b_rels[@]}; i++)); do
                    case "${b_kinds[i]}" in
                        L) printf 'L %s -> %s\n' "${b_rels[i]}" "${b_targets[i]}" ;;
                        F)
                            printf 'F %s %s %s\n' "${b_modes[reg_i]}" "${E2E_HASH_DIGESTS[a_reg_count + reg_i]}" "${b_rels[i]}"
                            reg_i=$((reg_i + 1))
                            ;;
                        D) printf 'D %s\n' "${b_rels[i]}" ;;
                        *) printf 'O %s\n' "${b_rels[i]}" ;;
                    esac
                done
            } >>"$out_b" 2>>"$out_b.err"
        fi
        return 0
    fi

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
    [ "${#E2E_SCAN_REG_PATHS[@]}" -eq 0 ] || E2E_HASH_PATHS+=("${E2E_SCAN_REG_PATHS[@]}")

    e2e_file_manifest_hash_batch "$out_a.pair" "$need_stat" 2>>"$out_a.err" || return 1

    if [ "${#a_rels[@]}" -gt 0 ]; then
        local i reg_i=0 target mode_val
        {
            for ((i = 0; i < ${#a_rels[@]}; i++)); do
                case "${a_kinds[i]}" in
                    L)
                        if [ "$need_stat" -eq 0 ]; then
                            target="${a_targets[i]}"
                        else
                            target="$(readlink "${a_paths[i]}")" || return 1
                        fi
                        printf 'L %s -> %s\n' "${a_rels[i]}" "$target"
                        ;;
                    F)
                        if [ "$need_stat" -eq 0 ]; then
                            mode_val="${a_modes[reg_i]}"
                        else
                            mode_val="${E2E_HASH_MODES[reg_i]}"
                        fi
                        printf 'F %s %s %s\n' "$mode_val" "${E2E_HASH_DIGESTS[reg_i]}" "${a_rels[i]}"
                        reg_i=$((reg_i + 1))
                        ;;
                    D) printf 'D %s\n' "${a_rels[i]}" ;;
                    *) printf 'O %s\n' "${a_rels[i]}" ;;
                esac
            done
        } >>"$out_a" 2>>"$out_a.err" || return 1
    fi

    e2e_file_manifest_emit "$a_reg_count" >>"$out_b" 2>>"$out_b.err" || return 1
}

# Writes the [config] section and [hooks] header for repository $1.
e2e_capture_config_header() {
    local repo="$1"
    [ -d "$repo" ] || return 1
    printf '[config]\n'
    if [ -f "$repo/.git/config" ]; then
        local cfg="" cfg_rc=0
        if [ -r "$repo/.git/config" ]; then
            LC_ALL=C IFS= read -r -d '' cfg < "$repo/.git/config" || cfg_rc=$?
            if [ "$cfg_rc" -eq 0 ] && [ -s "$repo/.git/config" ]; then
                cat "$repo/.git/config" || return 1
            else
                printf '%s' "$cfg"
            fi
        else
            cat "$repo/.git/config" || return 1
        fi
    else
        printf '<missing>\n'
    fi
    printf '[hooks]\n'
}

# Returns 0 when hook directory $1 contains at least one entry (including
# dotfiles), preserving the caller's nullglob and dotglob shell options.
e2e_hooks_dir_has_entries() {
    local hooks_dir="$1"
    local had_nullglob=0 had_dotglob=0
    shopt -q nullglob && had_nullglob=1
    shopt -q dotglob && had_dotglob=1
    shopt -s nullglob dotglob
    local entries=("$hooks_dir"/*)
    [ "$had_nullglob" -eq 1 ] || shopt -u nullglob
    [ "$had_dotglob" -eq 1 ] || shopt -u dotglob
    [ "${#entries[@]}" -gt 0 ]
}

# Scans regular files under $1/.git/hooks into E2E_HOOK_PATHS, E2E_HOOK_RELS,
# and E2E_HOOK_MODES (when E2E_FIND_HAS_PRINTF=1) without a subshell or cd.
e2e_hooks_scan_single() {
    local repo="$1" tmp_base="$2"
    local repo_prefix="${repo%/}" hooks_dir strip_prefix
    [ -n "$repo_prefix" ] || repo_prefix="/"
    if [ "$repo_prefix" = "/" ]; then
        hooks_dir="/.git/hooks"
        strip_prefix="/"
    else
        hooks_dir="$repo_prefix/.git/hooks"
        strip_prefix="$repo_prefix/"
    fi

    E2E_HOOK_PATHS=()
    E2E_HOOK_RELS=()
    E2E_HOOK_MODES=()
    E2E_SORT_ITEMS=()

    local tmp_find="$tmp_base.find" rec path fmode
    if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
        find "$hooks_dir" -type f -printf '%p\t%m\0' >"$tmp_find" 2>/dev/null || true
    else
        find "$hooks_dir" -type f -print0 >"$tmp_find" 2>/dev/null || true
    fi

    if [ -s "$tmp_find" ]; then
        while IFS= read -r -d '' rec; do
            E2E_SORT_ITEMS+=("$rec")
        done <"$tmp_find"
        e2e_sort_records_c "$tmp_base" "$tmp_find"
    fi

    if [ "${#E2E_SORT_ITEMS[@]}" -eq 0 ]; then
        return 0
    fi

    if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ]; then
        for rec in "${E2E_SORT_ITEMS[@]}"; do
            rec="${rec%$'\r'}"
            path="${rec%%$'\t'*}"
            fmode="${rec#*$'\t'}"
            E2E_HOOK_PATHS+=("$path")
            E2E_HOOK_RELS+=("${path#"$strip_prefix"}")
            E2E_HOOK_MODES+=("${fmode%$'\r'}")
        done
    else
        for path in "${E2E_SORT_ITEMS[@]}"; do
            E2E_HOOK_PATHS+=("$path")
            E2E_HOOK_RELS+=("${path#"$strip_prefix"}")
        done
    fi
}

e2e_capture_config_hooks() {
    local repo="$1" out="$2"
    e2e_probe_find_printf
    {
        e2e_capture_config_header "$repo" || return 1
        if [ -d "$repo/.git/hooks" ]; then
            if e2e_hooks_dir_has_entries "$repo/.git/hooks"; then
                e2e_hooks_scan_single "$repo" "$out.tmp" || return 1
                local hook_count="${#E2E_HOOK_PATHS[@]}"
                if [ "$hook_count" -gt 0 ]; then
                    local need_stat=0 i mode_val
                    [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] || need_stat=1
                    E2E_HASH_PATHS=("${E2E_HOOK_PATHS[@]}")
                    e2e_file_manifest_hash_batch "$out.tmp" "$need_stat" || return 1
                    for ((i = 0; i < hook_count; i++)); do
                        if [ "$need_stat" -eq 0 ]; then
                            mode_val="${E2E_HOOK_MODES[i]}"
                        else
                            mode_val="${E2E_HASH_MODES[i]}"
                        fi
                        printf '%s %s %s\n' "$mode_val" "${E2E_HASH_DIGESTS[i]}" "${E2E_HOOK_RELS[i]}"
                    done
                fi
            fi
        else
            printf '<no hooks directory>\n'
        fi
    } >"$out" 2>"$out.err"
}

# Captures .git/config and .git/hooks for a repository pair, batching find
# (when GNU -printf is available and paths do not overlap) and sha256sum
# (plus stat in non-GNU find mode) across both sides.
e2e_capture_config_hooks_pair() {
    local repo_a="$1" out_a="$2" repo_b="$3" out_b="$4"
    e2e_probe_find_printf

    e2e_capture_config_header "$repo_a" >"$out_a" 2>"$out_a.err" || return 1
    e2e_capture_config_header "$repo_b" >"$out_b" 2>"$out_b.err" || return 1

    local a_has_hooks=0 b_has_hooks=0
    if [ -d "$repo_a/.git/hooks" ]; then
        if e2e_hooks_dir_has_entries "$repo_a/.git/hooks"; then
            a_has_hooks=1
        fi
    else
        printf '<no hooks directory>\n' >>"$out_a"
    fi
    if [ -d "$repo_b/.git/hooks" ]; then
        if e2e_hooks_dir_has_entries "$repo_b/.git/hooks"; then
            b_has_hooks=1
        fi
    else
        printf '<no hooks directory>\n' >>"$out_b"
    fi
    if [ "$a_has_hooks" -eq 0 ] && [ "$b_has_hooks" -eq 0 ]; then
        return 0
    fi

    local need_stat=0
    [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] || need_stat=1

    local a_rels=() a_modes=() b_rels=() b_modes=()
    local a_count=0 b_count=0
    E2E_HASH_PATHS=()

    if [ "$need_stat" -eq 0 ] && [ "$a_has_hooks" -eq 1 ] && [ "$b_has_hooks" -eq 1 ] && e2e_paths_disjoint "$repo_a" "$repo_b"; then
        local strip_a="$repo_a/" strip_b="$repo_b/"
        local tmp_find="$out_a.pair.find" rec path fmode
        local b_recs=()
        E2E_SORT_ITEMS=()

        find "$repo_a/.git/hooks" "$repo_b/.git/hooks" -type f -printf '%p\t%m\0' >"$tmp_find" 2>/dev/null || true

        if [ -s "$tmp_find" ]; then
            while IFS= read -r -d '' rec; do
                rec="${rec%$'\r'}"
                path="${rec%%$'\t'*}"
                case "$path" in
                    "$strip_a"*) E2E_SORT_ITEMS+=("$rec") ;;
                    "$strip_b"*) b_recs+=("$rec") ;;
                esac
            done <"$tmp_find"
        fi

        if [ "${#E2E_SORT_ITEMS[@]}" -gt 0 ]; then
            e2e_sort_records_c "$out_a.tmp"
            for rec in "${E2E_SORT_ITEMS[@]}"; do
                path="${rec%%$'\t'*}"
                fmode="${rec#*$'\t'}"
                E2E_HASH_PATHS+=("$path")
                a_rels+=("${path#"$strip_a"}")
                a_modes+=("${fmode%$'\r'}")
            done
        fi
        a_count="${#E2E_HASH_PATHS[@]}"

        E2E_SORT_ITEMS=()
        if [ "${#b_recs[@]}" -gt 0 ]; then
            E2E_SORT_ITEMS=("${b_recs[@]}")
            e2e_sort_records_c "$out_b.tmp"
            for rec in "${E2E_SORT_ITEMS[@]}"; do
                path="${rec%%$'\t'*}"
                fmode="${rec#*$'\t'}"
                E2E_HASH_PATHS+=("$path")
                b_rels+=("${path#"$strip_b"}")
                b_modes+=("${fmode%$'\r'}")
            done
        fi
    else
        if [ "$a_has_hooks" -eq 1 ]; then
            e2e_hooks_scan_single "$repo_a" "$out_a.tmp" 2>>"$out_a.err" || return 1
            [ "${#E2E_HOOK_RELS[@]}" -eq 0 ] || a_rels=("${E2E_HOOK_RELS[@]}")
            [ "${#E2E_HOOK_MODES[@]}" -eq 0 ] || a_modes=("${E2E_HOOK_MODES[@]}")
            [ "${#E2E_HOOK_PATHS[@]}" -eq 0 ] || E2E_HASH_PATHS=("${E2E_HOOK_PATHS[@]}")
        fi
        a_count="${#E2E_HASH_PATHS[@]}"

        if [ "$b_has_hooks" -eq 1 ]; then
            e2e_hooks_scan_single "$repo_b" "$out_b.tmp" 2>>"$out_b.err" || return 1
            [ "${#E2E_HOOK_RELS[@]}" -eq 0 ] || b_rels=("${E2E_HOOK_RELS[@]}")
            [ "${#E2E_HOOK_MODES[@]}" -eq 0 ] || b_modes=("${E2E_HOOK_MODES[@]}")
            [ "${#E2E_HOOK_PATHS[@]}" -eq 0 ] || E2E_HASH_PATHS+=("${E2E_HOOK_PATHS[@]}")
        fi
    fi

    e2e_file_manifest_hash_batch "$out_a.pair" "$need_stat" 2>>"$out_a.err" || return 1

    local i mode_val
    if [ "$a_count" -gt 0 ]; then
        {
            for ((i = 0; i < a_count; i++)); do
                if [ "$need_stat" -eq 0 ]; then
                    mode_val="${a_modes[i]}"
                else
                    mode_val="${E2E_HASH_MODES[i]}"
                fi
                printf '%s %s %s\n' "$mode_val" "${E2E_HASH_DIGESTS[i]}" "${a_rels[i]}"
            done
        } >>"$out_a" 2>>"$out_a.err"
    fi

    b_count="${#b_rels[@]}"
    if [ "$b_count" -gt 0 ]; then
        {
            for ((i = 0; i < b_count; i++)); do
                if [ "$need_stat" -eq 0 ]; then
                    mode_val="${b_modes[i]}"
                else
                    mode_val="${E2E_HASH_MODES[a_count + i]}"
                fi
                printf '%s %s %s\n' "$mode_val" "${E2E_HASH_DIGESTS[a_count + i]}" "${b_rels[i]}"
            done
        } >>"$out_b" 2>>"$out_b.err"
    fi
}
