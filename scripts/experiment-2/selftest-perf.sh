# shellcheck shell=bash
# Regression checks for harness fork reduction, conditional helper sourcing,
# paired state capture, and read-only base-repo reuse. Sourced by
# scripts/experiment-2/selftest.sh.

file_manifest_parity() {
    local dir="$tmp/manifest-repo"
    mkdir -p "$dir/sub/deep" "$dir/.git" "$dir/.ord"
    printf 'hello\n' > "$dir/README.md"
    printf '#!/bin/sh\necho hi\n' > "$dir/sub/run.sh"
    chmod +x "$dir/sub/run.sh" 2>/dev/null || true
    printf 'nested file\n' > "$dir/sub/deep/a b.txt"
    printf 'ignored git\n' > "$dir/.git/HEAD"
    printf 'ignored ord\n' > "$dir/.ord/state"
    ln -s README.md "$dir/link-to-readme" 2>/dev/null || true

    # Reference per-file baseline
    (
        cd "$dir" || exit 1
        find . \( -name .git -o -name .ord \) -prune -o -print0 2>/dev/null \
            | LC_ALL=C sort -z \
            | while IFS= read -r -d '' path; do
                local_rel="${path#./}"
                [ "$local_rel" = "." ] && continue
                if [ -L "$path" ]; then
                    target="$(readlink "$path")" || exit 1
                    printf 'L %s -> %s\n' "$local_rel" "$target"
                elif [ -f "$path" ]; then
                    mode="$(stat -c '%a' -- "$path" 2>/dev/null || printf '?')" || exit 1
                    hash="$(sha256sum -- "$path" 2>/dev/null | awk 'NR == 1 { print $1 }')" || exit 1
                    printf 'F %s %s %s\n' "$mode" "$hash" "$local_rel"
                elif [ -d "$path" ]; then
                    printf 'D %s\n' "$local_rel"
                else
                    printf 'O %s\n' "$local_rel"
                fi
            done
    ) > "$tmp/manifest.expected"
    e2e_file_manifest "$dir" > "$tmp/manifest.actual"
    cmp -s "$tmp/manifest.expected" "$tmp/manifest.actual" || return 1
    E2E_FIND_HAS_PRINTF=0 e2e_file_manifest "$dir" > "$tmp/manifest.bsd"
    cmp -s "$tmp/manifest.expected" "$tmp/manifest.bsd"
}
check 'e2e_file_manifest matches per-file baseline byte for byte' file_manifest_parity

run_eval_repeated_path_launch_failure() {
    local out="$tmp/repeat.out" err="$tmp/repeat.err" code
    code="$(e2e_run_eval "$tmp/repo" 'true' "$out" "$err" "" "$tmp" "")"
    [ "$code" = "0" ] || return 1
    [ ! -s "$out.started" ] || return 1
    code="$(PATH="$rejecting_path" e2e_run_eval "$tmp/repo" 'true' "$out" "$err" "" "$tmp" "")"
    e2e_launch_failed "$code" && [ ! -s "$out.started" ]
}
check 'e2e_run_eval detects launch failure across repeated output paths' run_eval_repeated_path_launch_failure

run_eval_conditional_helpers() {
    local dir="$tmp/cond-helpers" code
    mkdir -p "$dir/bin" "$dir/repo"
    cat > "$dir/bin/fake-git" <<'SH'
#!/bin/sh
printf 'fake-git:%s\n' "$*"
SH
    cat > "$dir/bin/fake-ord" <<'SH'
#!/bin/sh
printf 'fake-ord:%s\n' "$*"
SH
    chmod +x "$dir/bin/fake-git" "$dir/bin/fake-ord"

    # Sentinel helpers file that records every time it is sourced.
    cat > "$dir/sentinel-helpers.sh" <<EOF
printf 'sourced\n' >> "$dir/sourced.log"
source "$E2E_HELPERS_PATH"
EOF
    : > "$dir/sourced.log"

    # 1. Plain git/ord script must NOT source helpers.sh and must still invoke wrappers.
    code="$(
        E2E_GIT_BIN="$dir/bin/fake-git" E2E_ORD_BIN="$dir/bin/fake-ord" \
            E2E_HELPERS_PATH="$dir/sentinel-helpers.sh" \
            e2e_run_eval "$dir/repo" 'git status --short; ord status' "$dir/plain.out" "$dir/plain.err" "" "$dir" ""
    )"
    [ "$code" = "0" ] || return 1
    [ ! -s "$dir/sourced.log" ] || return 1
    grep -Fq 'fake-git:status --short' "$dir/plain.out" || return 1
    grep -Fq 'fake-ord:status' "$dir/plain.out" || return 1

    # 2. Script referencing a helper MUST source helpers.sh and execute the helper.
    code="$(
        E2E_GIT_BIN="$dir/bin/fake-git" E2E_ORD_BIN="$dir/bin/fake-ord" \
            E2E_HELPERS_PATH="$dir/sentinel-helpers.sh" \
            e2e_run_eval "$dir/repo" 'expect_exit 7 sh -c "exit 7"' "$dir/helper.out" "$dir/helper.err" "" "$dir" ""
    )"
    [ "$code" = "0" ] || return 1
    [ -s "$dir/sourced.log" ] || return 1
}
if command -v timeout >/dev/null 2>&1; then
    check 'e2e_run_eval sources helpers.sh only when a helper is referenced' run_eval_conditional_helpers
fi

capture_state_pair_parity() {
    local dir="$tmp/pair-parity"
    mkdir -p "$dir/repo-a/sub" "$dir/repo-b/sub"
    (
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"

        local r
        for r in "$dir/repo-a" "$dir/repo-b"; do
            git init -q --template= -b main "$r"
            git -C "$r" config user.name 'Selftest'
            git -C "$r" config user.email 'selftest@example.invalid'
            printf 'hello\n' > "$r/README.md"
            printf 'space file\n' > "$r/sub/a b.txt"
            printf '#!/bin/sh\necho hi\n' > "$r/sub/run.sh"
            chmod +x "$r/sub/run.sh" 2>/dev/null || true
            ln -s README.md "$r/link-readme" 2>/dev/null || true
            git -C "$r" add README.md 'sub/a b.txt' sub/run.sh
            [ ! -L "$r/link-readme" ] || git -C "$r" add link-readme
            git -C "$r" commit -q -m 'base'
        done
        # Diverge repo-b slightly so paired hashing exercises distinct files on each side.
        printf 'extra b\n' > "$dir/repo-b/extra.txt"
        mkdir -p "$dir/repo-a/.ord"
        printf 'ignored\n' > "$dir/repo-a/.ord/state"
        git -C "$dir/repo-a" update-ref refs/ord/internal HEAD

        # Nested repository inside repo-a to exercise overlapping-path fallback.
        local nested="$dir/repo-a/nested-repo"
        mkdir -p "$nested"
        git init -q --template= -b main "$nested"
        git -C "$nested" config user.name 'Selftest'
        git -C "$nested" config user.email 'selftest@example.invalid'
        printf 'nested\n' > "$nested/inside.txt"
        git -C "$nested" add inside.txt
        git -C "$nested" commit -q -m 'nested'

        local mode
        for mode in 1 0; do
            if [ "$mode" = "1" ]; then
                e2e_probe_find_printf
                [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] || continue
            fi
            E2E_FIND_HAS_PRINTF="$mode" e2e_file_manifest "$dir/repo-a/" > "$dir/m-slash-$mode" || exit 1
            E2E_FIND_HAS_PRINTF="$mode" e2e_file_manifest "$dir/repo-a" > "$dir/m-plain-$mode" || exit 1
            cmp -s "$dir/m-slash-$mode" "$dir/m-plain-$mode" || exit 1

            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_state "$dir/repo-a" "$dir/single-a-$mode" || exit 1
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_state "$dir/repo-b" "$dir/single-b-$mode" || exit 1
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_state "$nested" "$dir/single-n-$mode" || exit 1

            # Disjoint pair
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_state_pair "$dir/repo-a" "$dir/pair-a-$mode" "$dir/repo-b" "$dir/pair-b-$mode" || exit 1
            cmp -s "$dir/single-a-$mode" "$dir/pair-a-$mode" || exit 1
            cmp -s "$dir/single-b-$mode" "$dir/pair-b-$mode" || exit 1
            [ ! -e "$dir/pair-a-$mode.tmp.refs" ] && [ ! -e "$dir/pair-a-$mode.tmp.ls" ] || exit 1
            [ ! -e "$dir/pair-a-$mode.pair.find" ] && [ ! -e "$dir/pair-a-$mode.pair.sha" ] || exit 1

            # Non-exclude for-each-ref fallback parity
            E2E_GIT_FOR_EACH_REF_EXCLUDE=0 E2E_FIND_HAS_PRINTF="$mode" e2e_capture_state_pair "$dir/repo-a" "$dir/noexcl-a-$mode" "$dir/repo-b" "$dir/noexcl-b-$mode" || exit 1
            cmp -s "$dir/single-a-$mode" "$dir/noexcl-a-$mode" || exit 1
            cmp -s "$dir/single-b-$mode" "$dir/noexcl-b-$mode" || exit 1

            # Trailing-slash fallback
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_state_pair "$dir/repo-a/" "$dir/slash-a-$mode" "$dir/repo-b/" "$dir/slash-b-$mode" || exit 1
            cmp -s "$dir/single-a-$mode" "$dir/slash-a-$mode" || exit 1
            cmp -s "$dir/single-b-$mode" "$dir/slash-b-$mode" || exit 1

            # Overlapping-path fallbacks (prefix/nested and identical path)
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_state_pair "$dir/repo-a" "$dir/nest-a-$mode" "$nested" "$dir/nest-n-$mode" || exit 1
            cmp -s "$dir/single-a-$mode" "$dir/nest-a-$mode" || exit 1
            cmp -s "$dir/single-n-$mode" "$dir/nest-n-$mode" || exit 1

            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_state_pair "$dir/repo-a" "$dir/same-a-$mode" "$dir/repo-a" "$dir/same-b-$mode" || exit 1
            cmp -s "$dir/single-a-$mode" "$dir/same-a-$mode" || exit 1
            cmp -s "$dir/single-a-$mode" "$dir/same-b-$mode" || exit 1
        done

        # Failing git ls-files must return non-zero without leaking temp files.
        local non_git="$dir/not-a-repo"
        mkdir -p "$non_git"
        ! e2e_capture_state_pair "$dir/repo-a" "$dir/fail-a" "$non_git" "$dir/fail-b" || exit 1
        [ ! -e "$dir/fail-a.tmp.refs" ] && [ ! -e "$dir/fail-a.tmp.ls" ] || exit 1
        [ ! -e "$dir/fail-b.tmp.refs" ] && [ ! -e "$dir/fail-b.tmp.ls" ] || exit 1
        [ ! -e "$dir/fail-a.pair.find" ] && [ ! -e "$dir/fail-a.pair.sha" ] || exit 1
    )
}
check 'e2e_capture_state_pair and trailing-slash e2e_file_manifest match single-repo output in both find modes' capture_state_pair_parity

capture_config_hooks_modes_and_pair_parity() {
    local dir="$tmp/hooks-pair-parity"
    mkdir -p "$dir"
    (
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"

        # 1. Full repo with default .sample hooks, executable hook, and space in filename
        local repo_a="$dir/repo-a"
        command git init -q "$repo_a"
        printf '#!/bin/sh\nexit 0\n' > "$repo_a/.git/hooks/pre-commit"
        chmod +x "$repo_a/.git/hooks/pre-commit" 2>/dev/null || true
        printf '#!/bin/sh\necho spaced\n' > "$repo_a/.git/hooks/custom hook.sh"

        # 2. Second full repo with hidden hook and distinct executable hook
        local repo_b="$dir/repo-b"
        command git init -q "$repo_b"
        printf '#!/bin/sh\nexit 0\n' > "$repo_b/.git/hooks/.hidden-hook"
        printf '#!/bin/sh\necho post\n' > "$repo_b/.git/hooks/post-commit"
        chmod +x "$repo_b/.git/hooks/post-commit" 2>/dev/null || true

        # 3. Empty hooks dir, hidden-only hooks dir, and missing hooks dir
        local repo_empty="$dir/repo-empty"
        mkdir -p "$repo_empty/.git/hooks"
        printf '[core]\n\trepositoryformatversion = 0\n' > "$repo_empty/.git/config"

        local repo_hidden="$dir/repo-hidden"
        mkdir -p "$repo_hidden/.git/hooks"
        printf '[core]\n\trepositoryformatversion = 0\n' > "$repo_hidden/.git/config"
        printf '#!/bin/sh\nexit 0\n' > "$repo_hidden/.git/hooks/.hidden-only"

        local repo_missing="$dir/repo-missing"
        mkdir -p "$repo_missing/.git"

        # 4. Nested repo inside repo_a to exercise overlapping-path fallback
        local repo_nested="$repo_a/nested-hooks"
        mkdir -p "$repo_nested/.git/hooks"
        printf '[core]\n\trepositoryformatversion = 0\n' > "$repo_nested/.git/config"
        printf '#!/bin/sh\necho nested\n' > "$repo_nested/.git/hooks/pre-push"

        # 5. Nested hook subdirectories and symlinked hooks to exercise non-flat fallback
        local repo_sub="$dir/repo-sub-hooks"
        mkdir -p "$repo_sub/.git/hooks/sub/deep" "$repo_sub/.git/hooks/empty-sub"
        printf '[core]\n\trepositoryformatversion = 0\n' > "$repo_sub/.git/config"
        printf '#!/bin/sh\necho top\n' > "$repo_sub/.git/hooks/pre-commit"
        printf '#!/bin/sh\necho sub\n' > "$repo_sub/.git/hooks/sub/nested-hook"
        chmod +x "$repo_sub/.git/hooks/sub/nested-hook" 2>/dev/null || true
        printf '#!/bin/sh\necho deep\n' > "$repo_sub/.git/hooks/sub/deep/hook-2"

        local repo_symlink="$dir/repo-symlink-hooks"
        mkdir -p "$repo_symlink/.git/hooks"
        printf '[core]\n\trepositoryformatversion = 0\n' > "$repo_symlink/.git/config"
        printf '#!/bin/sh\necho real\n' > "$repo_symlink/.git/hooks/pre-commit"
        ln -s pre-commit "$repo_symlink/.git/hooks/link-hook" 2>/dev/null || true
        ln -s missing-target "$repo_symlink/.git/hooks/dangling-link" 2>/dev/null || true

        ref_hooks() {
            local repo="$1" out="$2"
            (
                cd "$repo" || exit 1
                printf '[config]\n'
                if [ -f .git/config ]; then
                    cat .git/config || exit 1
                else
                    printf '<missing>\n'
                fi
                printf '[hooks]\n'
                if [ -d .git/hooks ]; then
                    find .git/hooks -type f -print0 2>/dev/null | LC_ALL=C sort -z | while IFS= read -r -d '' hook; do
                        mode="$(stat -c '%a' -- "$hook" 2>/dev/null || printf '?')" || exit 1
                        hash="$(sha256sum -- "$hook" 2>/dev/null | awk 'NR == 1 { print $1 }')" || exit 1
                        printf '%s %s %s\n' "$mode" "$hash" "$hook"
                    done
                else
                    printf '<no hooks directory>\n'
                fi
            ) >"$out" 2>"$out.err"
        }

        ref_hooks "$repo_a" "$dir/ref-a" || exit 1
        ref_hooks "$repo_b" "$dir/ref-b" || exit 1
        ref_hooks "$repo_empty" "$dir/ref-empty" || exit 1
        ref_hooks "$repo_hidden" "$dir/ref-hidden" || exit 1
        ref_hooks "$repo_missing" "$dir/ref-missing" || exit 1
        ref_hooks "$repo_nested" "$dir/ref-nested" || exit 1
        ref_hooks "$repo_sub" "$dir/ref-sub" || exit 1
        ref_hooks "$repo_symlink" "$dir/ref-symlink" || exit 1

        local mode
        for mode in 1 0; do
            if [ "$mode" = "1" ]; then
                e2e_probe_find_printf
                [ "${E2E_FIND_HAS_PRINTF:-0}" = "1" ] || continue
            fi

            # Single-repo parity in both find modes (including trailing slash, nested dirs, symlinks)
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks "$repo_a" "$dir/s-a-$mode" || exit 1
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks "$repo_a/" "$dir/s-aslash-$mode" || exit 1
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks "$repo_hidden" "$dir/s-hidden-$mode" || exit 1
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks "$repo_empty" "$dir/s-empty-$mode" || exit 1
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks "$repo_missing" "$dir/s-missing-$mode" || exit 1
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks "$repo_sub" "$dir/s-sub-$mode" || exit 1
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks "$repo_symlink" "$dir/s-sym-$mode" || exit 1
            cmp -s "$dir/ref-a" "$dir/s-a-$mode" || exit 1
            cmp -s "$dir/ref-a" "$dir/s-aslash-$mode" || exit 1
            cmp -s "$dir/ref-hidden" "$dir/s-hidden-$mode" || exit 1
            cmp -s "$dir/ref-empty" "$dir/s-empty-$mode" || exit 1
            cmp -s "$dir/ref-missing" "$dir/s-missing-$mode" || exit 1
            cmp -s "$dir/ref-sub" "$dir/s-sub-$mode" || exit 1
            cmp -s "$dir/ref-symlink" "$dir/s-sym-$mode" || exit 1

            # Paired disjoint full repos (flat glob fast path)
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks_pair "$repo_a" "$dir/p-a-$mode" "$repo_b" "$dir/p-b-$mode" || exit 1
            cmp -s "$dir/ref-a" "$dir/p-a-$mode" || exit 1
            cmp -s "$dir/ref-b" "$dir/p-b-$mode" || exit 1
            [ ! -e "$dir/p-a-$mode.pair.stat" ] && [ ! -e "$dir/p-a-$mode.pair.sha" ] && [ ! -e "$dir/p-a-$mode.pair.find" ] || exit 1

            # Paired nested hook subdirectories and symlinked hooks (non-flat fallback)
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks_pair "$repo_sub" "$dir/psub-a-$mode" "$repo_symlink" "$dir/psub-b-$mode" || exit 1
            cmp -s "$dir/ref-sub" "$dir/psub-a-$mode" || exit 1
            cmp -s "$dir/ref-symlink" "$dir/psub-b-$mode" || exit 1
            [ ! -e "$dir/psub-a-$mode.pair.stat" ] && [ ! -e "$dir/psub-a-$mode.pair.sha" ] && [ ! -e "$dir/psub-a-$mode.pair.find" ] || exit 1

            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks_pair "$repo_a" "$dir/pfs-a-$mode" "$repo_sub" "$dir/pfs-b-$mode" || exit 1
            cmp -s "$dir/ref-a" "$dir/pfs-a-$mode" || exit 1
            cmp -s "$dir/ref-sub" "$dir/pfs-b-$mode" || exit 1

            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks_pair "$repo_a" "$dir/pfy-a-$mode" "$repo_symlink" "$dir/pfy-b-$mode" || exit 1
            cmp -s "$dir/ref-a" "$dir/pfy-a-$mode" || exit 1
            cmp -s "$dir/ref-symlink" "$dir/pfy-b-$mode" || exit 1

            # Paired mixed states: hidden vs empty, empty vs missing
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks_pair "$repo_hidden" "$dir/pm-h-$mode" "$repo_empty" "$dir/pm-e-$mode" || exit 1
            cmp -s "$dir/ref-hidden" "$dir/pm-h-$mode" || exit 1
            cmp -s "$dir/ref-empty" "$dir/pm-e-$mode" || exit 1

            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks_pair "$repo_empty" "$dir/pm2-e-$mode" "$repo_missing" "$dir/pm2-m-$mode" || exit 1
            cmp -s "$dir/ref-empty" "$dir/pm2-e-$mode" || exit 1
            cmp -s "$dir/ref-missing" "$dir/pm2-m-$mode" || exit 1

            # Trailing-slash and overlapping-path fallbacks
            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks_pair "$repo_a/" "$dir/ps-a-$mode" "$repo_b/" "$dir/ps-b-$mode" || exit 1
            cmp -s "$dir/ref-a" "$dir/ps-a-$mode" || exit 1
            cmp -s "$dir/ref-b" "$dir/ps-b-$mode" || exit 1

            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks_pair "$repo_a" "$dir/pn-a-$mode" "$repo_nested" "$dir/pn-n-$mode" || exit 1
            cmp -s "$dir/ref-a" "$dir/pn-a-$mode" || exit 1
            cmp -s "$dir/ref-nested" "$dir/pn-n-$mode" || exit 1

            E2E_FIND_HAS_PRINTF="$mode" e2e_capture_config_hooks_pair "$repo_a" "$dir/psame-a-$mode" "$repo_a" "$dir/psame-b-$mode" || exit 1
            cmp -s "$dir/ref-a" "$dir/psame-a-$mode" || exit 1
            cmp -s "$dir/ref-a" "$dir/psame-b-$mode" || exit 1
        done

        # Verify nullglob/dotglob restoration in both unset and set states for paired capture.
        shopt -u nullglob dotglob
        e2e_capture_config_hooks_pair "$repo_hidden" "$dir/opt-unset-a" "$repo_empty" "$dir/opt-unset-b" || exit 1
        ! shopt -q nullglob || exit 1
        ! shopt -q dotglob || exit 1
        shopt -s nullglob dotglob
        e2e_capture_config_hooks_pair "$repo_hidden" "$dir/opt-set-a" "$repo_empty" "$dir/opt-set-b" || exit 1
        shopt -q nullglob || exit 1
        shopt -q dotglob || exit 1
    )
}
check 'e2e_capture_config_hooks and e2e_capture_config_hooks_pair match baseline in both find modes' capture_config_hooks_modes_and_pair_parity

readonly_row_safety() {
    local dir="$tmp/readonly-safety"
    mkdir -p "$dir/base-colocated/.ord" "$dir/base-plain" "$dir/rows/commands"
    (
        export E2E_WORK="$dir"
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1
        export GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"

        # Allowlist / denylist predicate checks.
        e2e_is_readonly_command_row archimport service - git_help 0 || exit 1
        e2e_is_readonly_command_row log inspect - 'git log --oneline --all' 0 || exit 1
        e2e_is_readonly_command_row remote-http helper - 'git_remote_capabilities http://example.invalid/repo.git' 0 || exit 1
        ! e2e_is_readonly_command_row check-ignore inspect - 'printf "ignored\n" > ignored.tmp; git check-ignore -v ignored.tmp' 0 || exit 1
        ! e2e_is_readonly_command_row diff-pairs inspect - 'git diff-tree -r -z HEAD~1 HEAD | git diff-pairs -z -p > pairs.out; grep -q "^+gamma" pairs.out' 0 || exit 1
        ! e2e_is_readonly_command_row mailinfo inspect - 'printf "x\n" | git mailinfo msg patch' 0 || exit 1
        ! e2e_is_readonly_command_row mailsplit inspect - 'printf "x\n" > mbox; git mailsplit -o. mbox' 0 || exit 1
        ! e2e_is_readonly_command_row log inspect prepare_topic 'git log --oneline --all' 0 || exit 1
        ! e2e_is_readonly_command_row log inspect - 'git log --oneline --all' 1 || exit 1
        ! e2e_is_readonly_command_row add change - 'git status' 0 || exit 1

        git init -q --template= -b main "$dir/base-colocated"
        git -C "$dir/base-colocated" config user.name 'Selftest'
        git -C "$dir/base-colocated" config user.email 'selftest@example.invalid'
        printf '*.tmp\n' > "$dir/base-colocated/.gitignore"
        printf 'hello\n' > "$dir/base-colocated/README.md"
        printf 'marker\n' > "$dir/base-colocated/.ord/state"
        mkdir -p "$dir/base-colocated/.git/info"
        printf '/.ord/\n' >> "$dir/base-colocated/.git/info/exclude"
        git -C "$dir/base-colocated" add .gitignore README.md
        git -C "$dir/base-colocated" commit -q -m 'base'
        cp -a "$dir/base-colocated/." "$dir/base-plain/"
        e2e_strip_ord_from_plain "$dir/base-plain"

        E2E_BASE_COLOCATED="$dir/base-colocated"
        E2E_BASE_PLAIN="$dir/base-plain"
        export E2E_BASE_COLOCATED E2E_BASE_PLAIN
        e2e_capture_base_fingerprints || exit 1

        E2E_COMMAND_RESULTS=()
        E2E_COMMAND_SAME_OR_DOCUMENTED=0
        E2E_COMMAND_FAILURES=0

        # 1. Read-only row skips cp -a and leaves base repos byte-for-byte intact.
        e2e_run_command_row $'log\tinspect\t-\tgit log --oneline --all\t0\t-' 1
        [ "$E2E_COMMAND_FAILURES" -eq 0 ] || exit 1
        [ ! -d "$dir/rows/commands/001-log/colocated" ] || exit 1
        [ ! -d "$dir/rows/commands/001-log/plain" ] || exit 1

        e2e_capture_state "$E2E_BASE_COLOCATED" "$dir/post-colocated.state" || exit 1
        e2e_capture_state "$E2E_BASE_PLAIN" "$dir/post-plain.state" || exit 1
        e2e_capture_objects_fingerprint "$E2E_BASE_COLOCATED" "$dir/post-colocated.objects" || exit 1
        e2e_capture_objects_fingerprint "$E2E_BASE_PLAIN" "$dir/post-plain.objects" || exit 1
        cmp -s "$E2E_BASE_COLOCATED_STATE" "$dir/post-colocated.state" || exit 1
        cmp -s "$E2E_BASE_PLAIN_STATE" "$dir/post-plain.state" || exit 1
        cmp -s "$E2E_BASE_COLOCATED_OBJECTS" "$dir/post-colocated.objects" || exit 1
        cmp -s "$E2E_BASE_PLAIN_OBJECTS" "$dir/post-plain.objects" || exit 1

        # 2. Mutating inspect row (check-ignore) still copies both repos and does not touch base repos.
        e2e_run_command_row $'check-ignore\tinspect\t-\tprintf "ignored\\n" > ignored.tmp; git check-ignore -v ignored.tmp\t0\t-' 2
        [ "$E2E_COMMAND_FAILURES" -eq 0 ] || exit 1
        [ -d "$dir/rows/commands/002-check-ignore/colocated" ] || exit 1
        [ -d "$dir/rows/commands/002-check-ignore/plain" ] || exit 1
        [ ! -e "$E2E_BASE_COLOCATED/ignored.tmp" ] || exit 1
        [ ! -e "$E2E_BASE_PLAIN/ignored.tmp" ] || exit 1
    )
}
check 'read-only command rows skip repo copies and preserve base-repo immutability' readonly_row_safety
