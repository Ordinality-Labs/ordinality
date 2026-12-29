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

# Formats [head], [refs], [index], [index-tags], and [files] header from
# pre-captured git for-each-ref and git ls-files --stage -t output files.
e2e_format_git_state_header() {
    local repo="$1" refs_file="$2" refs_ok="$3" ls_file="$4"
    local refs_out="" rline

    if [ "$refs_ok" -eq 1 ] && [ -s "$refs_file" ]; then
        if [ "${E2E_GIT_FOR_EACH_REF_EXCLUDE:-0}" = "1" ]; then
            IFS= read -r -d '' refs_out < "$refs_file" || true
            refs_out="${refs_out%$'\n'}"
        else
            while IFS= read -r rline || [ -n "$rline" ]; do
                case "$rline" in
                    refs/ord/*) continue ;;
                esac
                refs_out+="$rline"$'\n'
            done < "$refs_file"
            refs_out="${refs_out%$'\n'}"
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

    local index_stage="" index_tags="" ls_line
    if [ -s "$ls_file" ]; then
        while IFS= read -r ls_line || [ -n "$ls_line" ]; do
            ls_line="${ls_line%$'\r'}"
            index_stage+="${ls_line#* }"$'\n'
            index_tags+="${ls_line%% *} ${ls_line#*$'\t'}"$'\n'
        done < "$ls_file"
    fi
    printf '[index]\n%s[index-tags]\n%s[files]\n' "$index_stage" "$index_tags"
}

e2e_capture_git_state_header() {
    local repo="$1" tmp_base="${2:-}"
    [ -d "$repo" ] || return 1
    if [ -z "$tmp_base" ]; then
        if [ -n "${E2E_WORK:-}" ] && [ -d "$E2E_WORK" ]; then
            tmp_base="$E2E_WORK/.git-hdr-${BASHPID:-$$}"
        else
            tmp_base="${TMPDIR:-/tmp}/.e2e-git-hdr-${BASHPID:-$$}"
        fi
    fi

    local refs_file="$tmp_base.refs" ls_file="$tmp_base.ls"
    local refs_ok=0 ls_rc=0 rc=0

    if [ "${E2E_GIT_FOR_EACH_REF_EXCLUDE:-0}" = "1" ]; then
        if git -C "$repo" for-each-ref --exclude='refs/ord/*' --format='%(refname) %(objectname) %(objecttype)' >"$refs_file" 2>/dev/null; then
            refs_ok=1
        fi
    else
        if git -C "$repo" for-each-ref --format='%(refname) %(objectname) %(objecttype)' >"$refs_file" 2>/dev/null; then
            refs_ok=1
        fi
    fi

    git -C "$repo" ls-files --stage -t >"$ls_file" || ls_rc=$?
    if [ "$ls_rc" -eq 0 ]; then
        e2e_format_git_state_header "$repo" "$refs_file" "$refs_ok" "$ls_file" || rc=$?
    else
        rc="$ls_rc"
    fi
    rm -f "$refs_file" "$ls_file"
    return "$rc"
}

e2e_capture_state() {
    local repo="$1" out="$2"
    e2e_probe_git_for_each_ref_exclude "$repo"
    e2e_probe_find_printf
    {
        e2e_capture_git_state_header "$repo" "$out.tmp" || return 1
        e2e_file_manifest "$repo" "$out.tmp" || return 1
    } >"$out" 2>"$out.err"
}

# Parses sorted GNU find -printf '%p\t%y\t%m\t%l' records in E2E_SORT_ITEMS
# into E2E_SCAN_{RELS,KINDS,TARGETS,MODES} and appends regular paths to E2E_HASH_PATHS.
e2e_parse_printf_recs() {
    local strip_prefix="$1" rec path rest ftype fmode ftarget
    E2E_SCAN_RELS=()
    E2E_SCAN_KINDS=()
    E2E_SCAN_TARGETS=()
    E2E_SCAN_MODES=()
    for rec in "${E2E_SORT_ITEMS[@]}"; do
        path="${rec%%$'\t'*}"
        rest="${rec#*$'\t'}"
        ftype="${rest%%$'\t'*}"
        rest="${rest#*$'\t'}"
        fmode="${rest%%$'\t'*}"
        ftarget="${rest#*$'\t'}"
        E2E_SCAN_RELS+=("${path#"$strip_prefix"}")
        case "$ftype" in
            l) E2E_SCAN_KINDS+=("L"); E2E_SCAN_TARGETS+=("${ftarget%$'\r'}") ;;
            f) E2E_SCAN_KINDS+=("F"); E2E_SCAN_TARGETS+=(""); E2E_HASH_PATHS+=("$path"); E2E_SCAN_MODES+=("${fmode%$'\r'}") ;;
            d) E2E_SCAN_KINDS+=("D"); E2E_SCAN_TARGETS+=("") ;;
            *) E2E_SCAN_KINDS+=("O"); E2E_SCAN_TARGETS+=("") ;;
        esac
    done
}

# Captures state for a colocated/plain repository pair while overlapping git
# header queries, find, and sha256sum across both sides.
e2e_capture_state_pair() {
    local repo_a="$1" out_a="$2" repo_b="$3" out_b="$4"
    e2e_probe_git_for_each_ref_exclude "$repo_a"
    e2e_probe_find_printf
    [ -d "$repo_a" ] && [ -d "$repo_b" ] || return 1

    local refs_a="$out_a.tmp.refs" ls_a="$out_a.tmp.ls"
    local refs_b="$out_b.tmp.refs" ls_b="$out_b.tmp.ls"
    local pid_refs_a="" pid_ls_a="" pid_refs_b="" pid_ls_b=""
    local ref_args=(for-each-ref --format='%(refname) %(objectname) %(objecttype)')
    [ "${E2E_GIT_FOR_EACH_REF_EXCLUDE:-0}" != "1" ] || ref_args=(for-each-ref --exclude='refs/ord/*' --format='%(refname) %(objectname) %(objecttype)')

    git -C "$repo_a" "${ref_args[@]}" >"$refs_a" 2>/dev/null & pid_refs_a=$!
    git -C "$repo_b" "${ref_args[@]}" >"$refs_b" 2>/dev/null & pid_refs_b=$!
    git -C "$repo_a" ls-files --stage -t >"$ls_a" 2>"$out_a.err" & pid_ls_a=$!
    git -C "$repo_b" ls-files --stage -t >"$ls_b" 2>"$out_b.err" & pid_ls_b=$!

    if [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] && e2e_paths_disjoint "$repo_a" "$repo_b"; then
        local strip_a="$repo_a/" strip_b="$repo_b/"
        local tmp_find="$out_a.pair.find" tmp_sha="$out_a.pair.sha"
        local pid_find="" pid_sha="" rec path
        local b_recs=()
        E2E_SORT_ITEMS=()
        E2E_HASH_PATHS=()
        E2E_HASH_DIGESTS=()

        find "$repo_a" "$repo_b" \( -name .git -o -name .ord \) -prune -o -printf '%p\t%y\t%m\t%l\0' >"$tmp_find" 2>/dev/null &
        pid_find=$!
        wait "$pid_find" || true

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
            e2e_parse_printf_recs "$strip_a"
            a_rels=("${E2E_SCAN_RELS[@]}")
            a_kinds=("${E2E_SCAN_KINDS[@]}")
            a_targets=("${E2E_SCAN_TARGETS[@]}")
            [ "${#E2E_SCAN_MODES[@]}" -eq 0 ] || a_modes=("${E2E_SCAN_MODES[@]}")
        fi
        local a_reg_count="${#E2E_HASH_PATHS[@]}"

        E2E_SORT_ITEMS=()
        E2E_SCAN_RELS=()
        E2E_SCAN_KINDS=()
        E2E_SCAN_TARGETS=()
        E2E_SCAN_MODES=()
        if [ "${#b_recs[@]}" -gt 0 ]; then
            E2E_SORT_ITEMS=("${b_recs[@]}")
            e2e_sort_records_c "$out_b.tmp"
            e2e_parse_printf_recs "$strip_b"
        fi

        local reg_count="${#E2E_HASH_PATHS[@]}"
        if [ "$reg_count" -gt 0 ] && [ "$reg_count" -le 500 ]; then
            sha256sum -- "${E2E_HASH_PATHS[@]}" >"$tmp_sha" 2>/dev/null &
            pid_sha=$!
        fi

        local refs_a_ok=1 ls_a_rc=0 refs_b_ok=1 ls_b_rc=0 sha_rc=0 rc=0
        wait "$pid_refs_a" || refs_a_ok=0
        wait "$pid_ls_a" || ls_a_rc=$?
        if [ "$ls_a_rc" -eq 0 ]; then
            e2e_format_git_state_header "$repo_a" "$refs_a" "$refs_a_ok" "$ls_a" >"$out_a" 2>>"$out_a.err" || rc=1
        else
            rc=1
        fi

        wait "$pid_refs_b" || refs_b_ok=0
        wait "$pid_ls_b" || ls_b_rc=$?
        if [ "$ls_b_rc" -eq 0 ]; then
            e2e_format_git_state_header "$repo_b" "$refs_b" "$refs_b_ok" "$ls_b" >"$out_b" 2>>"$out_b.err" || rc=1
        else
            rc=1
        fi

        if [ -n "$pid_sha" ]; then
            wait "$pid_sha" || sha_rc=$?
            if [ "$rc" -eq 0 ] && [ "$sha_rc" -eq 0 ]; then
                local line
                while IFS= read -r line; do
                    line="${line%$'\r'}"
                    E2E_HASH_DIGESTS+=("${line%% *}")
                done <"$tmp_sha"
            fi
            if [ "$rc" -eq 0 ] && { [ "$sha_rc" -ne 0 ] || [ "${#E2E_HASH_DIGESTS[@]}" -ne "$reg_count" ]; }; then
                rc=1
            fi
        elif [ "$rc" -eq 0 ] && [ "$reg_count" -gt 500 ]; then
            e2e_file_manifest_hash_batch "$out_a.pair" 0 2>>"$out_a.err" || rc=1
        fi

        rm -f "$refs_a" "$ls_a" "$refs_b" "$ls_b" "$tmp_find" "$tmp_sha" \
            "$out_a.tmp.unsorted" "$out_a.tmp.sorted" "$out_b.tmp.unsorted" "$out_b.tmp.sorted"
        [ "$rc" -eq 0 ] || return 1

        if [ "${#a_rels[@]}" -gt 0 ]; then
            local i reg_i=0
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
            } >>"$out_a" 2>>"$out_a.err" || return 1
        fi

        if [ "${#E2E_SCAN_RELS[@]}" -gt 0 ]; then
            e2e_file_manifest_emit "$a_reg_count" >>"$out_b" 2>>"$out_b.err" || return 1
        fi
        return 0
    fi

    local need_stat=0 scan_rc=0
    [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] || need_stat=1

    e2e_file_manifest_scan "$repo_a" "$out_a.tmp" 2>>"$out_a.err" || scan_rc=1
    local a_paths=() a_rels=() a_kinds=() a_targets=() a_modes=()
    local a_reg_count="${#E2E_SCAN_REG_PATHS[@]}"
    [ "${#E2E_SCAN_PATHS[@]}" -eq 0 ] || a_paths=("${E2E_SCAN_PATHS[@]}")
    [ "${#E2E_SCAN_RELS[@]}" -eq 0 ] || a_rels=("${E2E_SCAN_RELS[@]}")
    [ "${#E2E_SCAN_KINDS[@]}" -eq 0 ] || a_kinds=("${E2E_SCAN_KINDS[@]}")
    [ "${#E2E_SCAN_TARGETS[@]}" -eq 0 ] || a_targets=("${E2E_SCAN_TARGETS[@]}")
    [ "${#E2E_SCAN_MODES[@]}" -eq 0 ] || a_modes=("${E2E_SCAN_MODES[@]}")
    E2E_HASH_PATHS=()
    [ "$a_reg_count" -eq 0 ] || E2E_HASH_PATHS=("${E2E_SCAN_REG_PATHS[@]}")

    if [ "$scan_rc" -eq 0 ]; then
        e2e_file_manifest_scan "$repo_b" "$out_b.tmp" 2>>"$out_b.err" || scan_rc=1
        [ "${#E2E_SCAN_REG_PATHS[@]}" -eq 0 ] || E2E_HASH_PATHS+=("${E2E_SCAN_REG_PATHS[@]}")
    fi

    local refs_a_ok=1 ls_a_rc=0 refs_b_ok=1 ls_b_rc=0 rc="$scan_rc"
    wait "$pid_refs_a" || refs_a_ok=0
    wait "$pid_ls_a" || ls_a_rc=$?
    if [ "$ls_a_rc" -eq 0 ]; then
        e2e_format_git_state_header "$repo_a" "$refs_a" "$refs_a_ok" "$ls_a" >"$out_a" 2>>"$out_a.err" || rc=1
    else
        rc=1
    fi

    wait "$pid_refs_b" || refs_b_ok=0
    wait "$pid_ls_b" || ls_b_rc=$?
    if [ "$ls_b_rc" -eq 0 ]; then
        e2e_format_git_state_header "$repo_b" "$refs_b" "$refs_b_ok" "$ls_b" >"$out_b" 2>>"$out_b.err" || rc=1
    else
        rc=1
    fi

    if [ "$rc" -eq 0 ]; then
        e2e_file_manifest_hash_batch "$out_a.pair" "$need_stat" 2>>"$out_a.err" || rc=1
    fi

    rm -f "$refs_a" "$ls_a" "$refs_b" "$ls_b" \
        "$out_a.tmp.find" "$out_a.tmp.sorted" "$out_a.tmp.unsorted" \
        "$out_b.tmp.find" "$out_b.tmp.sorted" "$out_b.tmp.unsorted" \
        "$out_a.pair.stat" "$out_a.pair.sha"
    [ "$rc" -eq 0 ] || return 1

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

# Lists "$1"/* in LC_ALL=C byte order with nullglob and dotglob enabled,
# restoring the caller's shell options. Populates E2E_HOOK_GLOB_ENTRIES and
# sets E2E_HOOK_GLOB_FLAT=1 when every entry is a non-symlink regular file.
# Returns 0 when at least one entry exists, 1 when empty.
e2e_hooks_dir_glob() {
    local hooks_dir="$1"
    local had_nullglob=0 had_dotglob=0
    shopt -q nullglob && had_nullglob=1
    shopt -q dotglob && had_dotglob=1
    shopt -s nullglob dotglob
    local LC_ALL=C
    E2E_HOOK_GLOB_ENTRIES=("$hooks_dir"/*)
    [ "$had_nullglob" -eq 1 ] || shopt -u nullglob
    [ "$had_dotglob" -eq 1 ] || shopt -u dotglob
    E2E_HOOK_GLOB_FLAT=1
    if [ "${#E2E_HOOK_GLOB_ENTRIES[@]}" -eq 0 ]; then
        return 1
    fi
    local entry
    for entry in "${E2E_HOOK_GLOB_ENTRIES[@]}"; do
        if [ -L "$entry" ] || [ ! -f "$entry" ]; then
            E2E_HOOK_GLOB_FLAT=0
            break
        fi
    done
    return 0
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
            if e2e_hooks_dir_glob "$repo/.git/hooks"; then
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

# Captures .git/config and .git/hooks for a repository pair, reusing LC_ALL=C
# sorted globs with overlapped stat/sha256sum for flat hook directories and
# falling back to find -type f for nested directories or symlinks.
e2e_capture_config_hooks_pair() {
    local repo_a="$1" out_a="$2" repo_b="$3" out_b="$4"
    e2e_probe_find_printf
    [ -d "$repo_a" ] && [ -d "$repo_b" ] || return 1

    local prefix_a="${repo_a%/}" prefix_b="${repo_b%/}"
    local strip_a="${prefix_a:+$prefix_a/}" strip_b="${prefix_b:+$prefix_b/}"
    [ -n "$strip_a" ] || strip_a="/"
    [ -n "$strip_b" ] || strip_b="/"
    local hooks_a="${strip_a}.git/hooks" hooks_b="${strip_b}.git/hooks"

    local a_dir_exists=0 b_dir_exists=0 a_has_hooks=0 b_has_hooks=0 a_flat=1 b_flat=1
    local a_glob=() b_glob=()
    if [ -d "$hooks_a" ]; then
        a_dir_exists=1
        if e2e_hooks_dir_glob "$hooks_a"; then
            a_has_hooks=1
            a_flat="$E2E_HOOK_GLOB_FLAT"
            a_glob=("${E2E_HOOK_GLOB_ENTRIES[@]}")
        fi
    fi
    if [ -d "$hooks_b" ]; then
        b_dir_exists=1
        if e2e_hooks_dir_glob "$hooks_b"; then
            b_has_hooks=1
            b_flat="$E2E_HOOK_GLOB_FLAT"
            b_glob=("${E2E_HOOK_GLOB_ENTRIES[@]}")
        fi
    fi

    if [ "$a_has_hooks" -eq 0 ] && [ "$b_has_hooks" -eq 0 ]; then
        e2e_capture_config_header "$repo_a" >"$out_a" 2>"$out_a.err" || return 1
        [ "$a_dir_exists" -eq 1 ] || printf '<no hooks directory>\n' >>"$out_a"
        e2e_capture_config_header "$repo_b" >"$out_b" 2>"$out_b.err" || return 1
        [ "$b_dir_exists" -eq 1 ] || printf '<no hooks directory>\n' >>"$out_b"
        return 0
    fi

    local need_stat=0 a_count=0 b_count=0 rc=0
    local a_rels=() a_modes=() b_rels=() b_modes=()
    E2E_HASH_PATHS=()

    if [ "$a_flat" -eq 1 ] && [ "$b_flat" -eq 1 ]; then
        need_stat=1
        local entry
        E2E_HASH_MODES=()
        E2E_HASH_DIGESTS=()
        if [ "$a_has_hooks" -eq 1 ]; then
            for entry in "${a_glob[@]}"; do
                E2E_HASH_PATHS+=("$entry")
                a_rels+=("${entry#"$strip_a"}")
            done
        fi
        a_count="${#E2E_HASH_PATHS[@]}"
        if [ "$b_has_hooks" -eq 1 ]; then
            for entry in "${b_glob[@]}"; do
                E2E_HASH_PATHS+=("$entry")
                b_rels+=("${entry#"$strip_b"}")
            done
        fi
        local total_count="${#E2E_HASH_PATHS[@]}"
        local tmp_stat="$out_a.pair.stat" tmp_sha="$out_a.pair.sha"
        local pid_stat="" pid_sha="" stat_rc=0 sha_rc=0

        if [ "$total_count" -gt 0 ] && [ "$total_count" -le 500 ]; then
            stat -c '%a' -- "${E2E_HASH_PATHS[@]}" >"$tmp_stat" 2>/dev/null & pid_stat=$!
            sha256sum -- "${E2E_HASH_PATHS[@]}" >"$tmp_sha" 2>/dev/null & pid_sha=$!
        fi

        e2e_capture_config_header "$repo_a" >"$out_a" 2>"$out_a.err" || rc=1
        [ "$rc" -ne 0 ] || [ "$a_dir_exists" -eq 1 ] || printf '<no hooks directory>\n' >>"$out_a"
        e2e_capture_config_header "$repo_b" >"$out_b" 2>"$out_b.err" || rc=1
        [ "$rc" -ne 0 ] || [ "$b_dir_exists" -eq 1 ] || printf '<no hooks directory>\n' >>"$out_b"

        if [ -n "$pid_stat" ]; then
            wait "$pid_stat" || stat_rc=$?
            wait "$pid_sha" || sha_rc=$?
            if [ "$rc" -eq 0 ] && [ "$stat_rc" -eq 0 ] && [ "$sha_rc" -eq 0 ]; then
                local line
                while IFS= read -r line; do
                    E2E_HASH_MODES+=("${line%$'\r'}")
                done <"$tmp_stat"
                while IFS= read -r line; do
                    line="${line%$'\r'}"
                    E2E_HASH_DIGESTS+=("${line%% *}")
                done <"$tmp_sha"
                if [ "${#E2E_HASH_MODES[@]}" -ne "$total_count" ] || [ "${#E2E_HASH_DIGESTS[@]}" -ne "$total_count" ]; then
                    rc=1
                fi
            else
                rc=1
            fi
        elif [ "$rc" -eq 0 ] && [ "$total_count" -gt 500 ]; then
            e2e_file_manifest_hash_batch "$out_a.pair" 1 2>>"$out_a.err" || rc=1
        fi
        rm -f "$tmp_stat" "$tmp_sha"
        [ "$rc" -eq 0 ] || return 1
    else
        e2e_capture_config_header "$repo_a" >"$out_a" 2>"$out_a.err" || return 1
        [ "$a_dir_exists" -eq 1 ] || printf '<no hooks directory>\n' >>"$out_a"
        e2e_capture_config_header "$repo_b" >"$out_b" 2>"$out_b.err" || return 1
        [ "$b_dir_exists" -eq 1 ] || printf '<no hooks directory>\n' >>"$out_b"

        [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] || need_stat=1

        if [ "$need_stat" -eq 0 ] && [ "$a_has_hooks" -eq 1 ] && [ "$b_has_hooks" -eq 1 ] && e2e_paths_disjoint "$repo_a" "$repo_b"; then
            local tmp_find="$out_a.pair.find" rec path fmode
            local b_recs=()
            E2E_SORT_ITEMS=()

            find "$hooks_a" "$hooks_b" -type f -printf '%p\t%m\0' >"$tmp_find" 2>/dev/null || true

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

        e2e_file_manifest_hash_batch "$out_a.pair" "$need_stat" 2>>"$out_a.err" || rc=1
        rm -f "$out_a.pair.find" "$out_a.pair.stat" "$out_a.pair.sha" \
            "$out_a.tmp.find" "$out_a.tmp.sorted" "$out_a.tmp.unsorted" \
            "$out_b.tmp.find" "$out_b.tmp.sorted" "$out_b.tmp.unsorted"
        [ "$rc" -eq 0 ] || return 1
    fi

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
