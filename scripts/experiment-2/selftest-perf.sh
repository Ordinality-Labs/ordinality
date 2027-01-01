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

simple_git_classifier_checks() {
    # Valid single-line git commands (plain, double-quoted literals, and standalone "$EXPERIMENT_REMOTE")
    e2e_is_simple_git_scenario 'git status' || return 1
    e2e_is_simple_git_scenario 'git log --oneline --all' || return 1
    e2e_is_simple_git_scenario 'git range-diff HEAD~1..HEAD HEAD~1..HEAD' || return 1
    e2e_is_simple_git_scenario 'git for-each-repo --config=maintenance.repo config --list' || return 1
    e2e_is_simple_git_scenario 'git url-parse -c scheme file:///tmp/repository' || return 1
    e2e_is_simple_git_scenario 'git check-mailmap "Experiment Two <experiment-two@example.invalid>"' || return 1
    e2e_is_simple_git_scenario 'git for-each-ref --format="%(refname) %(objectname)" refs/heads' || return 1
    e2e_is_simple_git_scenario 'git log --format="%H"' || return 1
    e2e_is_simple_git_scenario 'git ls-remote "$EXPERIMENT_REMOTE"' || return 1
    e2e_is_simple_git_scenario 'git fetch-pack "$EXPERIMENT_REMOTE" HEAD' || return 1
    e2e_is_simple_git_scenario 'git request-pull HEAD "$EXPERIMENT_REMOTE" main' || return 1
    e2e_is_simple_git_scenario 'git send-pack "$EXPERIMENT_REMOTE" main:refs/heads/matrix-send-pack' || return 1

    # Rejected: non-git, bare git, git_help, multiline, tabs, unquoted expansions, and shell metacharacters
    ! e2e_is_simple_git_scenario 'git_help' || return 1
    ! e2e_is_simple_git_scenario 'git' || return 1
    ! e2e_is_simple_git_scenario 'git   ' || return 1
    ! e2e_is_simple_git_scenario 'ord status' || return 1
    ! e2e_is_simple_git_scenario $'git status\ngit log' || return 1
    ! e2e_is_simple_git_scenario $'git status\r' || return 1
    ! e2e_is_simple_git_scenario $'git\tstatus' || return 1
    ! e2e_is_simple_git_scenario 'git status; git log' || return 1
    ! e2e_is_simple_git_scenario 'git status && git log' || return 1
    ! e2e_is_simple_git_scenario 'git diff | git patch-id' || return 1
    ! e2e_is_simple_git_scenario 'git status > out.txt' || return 1
    ! e2e_is_simple_git_scenario 'git apply < patch' || return 1
    ! e2e_is_simple_git_scenario 'git rev-parse $(echo HEAD)' || return 1
    ! e2e_is_simple_git_scenario 'git rev-parse `echo HEAD`' || return 1
    ! e2e_is_simple_git_scenario 'git ls-remote $EXPERIMENT_REMOTE' || return 1
    ! e2e_is_simple_git_scenario 'git ls-remote "$OTHER_VAR"' || return 1
    ! e2e_is_simple_git_scenario 'git ls-remote "prefix-$EXPERIMENT_REMOTE"' || return 1
    ! e2e_is_simple_git_scenario 'git ls-remote prefix"$EXPERIMENT_REMOTE"' || return 1
    ! e2e_is_simple_git_scenario 'git ls-remote "$EXPERIMENT_REMOTE"suffix' || return 1
    ! e2e_is_simple_git_scenario 'git worktree add "$PWD-wt" HEAD' || return 1
    ! e2e_is_simple_git_scenario 'git log --format="%H" > out.txt' || return 1
    ! e2e_is_simple_git_scenario 'git status "unclosed' || return 1
    ! e2e_is_simple_git_scenario "git log --format='%H'" || return 1
    ! e2e_is_simple_git_scenario 'git status \n' || return 1
    ! e2e_is_simple_git_scenario 'git verify-pack .git/objects/pack/*.pack' || return 1
    ! e2e_is_simple_git_scenario 'git ls-files a?b' || return 1
    ! e2e_is_simple_git_scenario 'git ls-files [a-z].txt' || return 1
    ! e2e_is_simple_git_scenario 'git status # comment' || return 1
    ! e2e_is_simple_git_scenario 'git log {a,b}' || return 1
    ! e2e_is_simple_git_scenario 'git status (sub)' || return 1
    ! e2e_is_simple_git_scenario 'git log !HEAD' || return 1
    ! e2e_is_simple_git_scenario 'git status ~/repo' || return 1
    ! e2e_is_simple_git_scenario 'git config --file=~/cfg --list' || return 1
}
check 'e2e_is_simple_git_scenario accepts plain, quoted, and $EXPERIMENT_REMOTE git commands and rejects metacharacters' simple_git_classifier_checks

run_eval_pair_git_help_and_simple_git() {
    local dir="$tmp/eval-pair"
    mkdir -p "$dir/bin" "$dir/repo-c" "$dir/repo-p"
    cat > "$dir/bin/fake-git" <<'SH'
#!/bin/sh
if [ "${1:-}" = "-C" ]; then
    repo="$2"
    shift 2
else
    repo="$PWD"
fi
cmd="${1:-}"
case "$cmd" in
    help0)
        printf 'usage: git help0 [<options>]\n'
        exit 0
        ;;
    help1-usage)
        printf 'usage: git help1-usage [<options>]\n' >&2
        exit 1
        ;;
    help129-usage)
        printf 'Usage: git help129-usage [<options>]\n' >&2
        exit 129
        ;;
    help1-err)
        printf "git: 'help1-err' is not a git command.\n" >&2
        exit 1
        ;;
    help129-err)
        printf 'fatal: unknown option\n' >&2
        exit 129
        ;;
    help2-err)
        printf 'usage: git help2-err\n' >&2
        exit 2
        ;;
    help-slow)
        sleep 10
        exit 0
        ;;
    simple-ok)
        printf 'repo=%s argc=%d' "$repo" "$#"
        for arg in "$@"; do
            printf ' [%s]' "$arg"
        done
        printf '\n'
        exit 0
        ;;
    simple-fail)
        printf 'boom:%s\n' "$*" >&2
        exit 3
        ;;
    simple-slow)
        sleep 10
        exit 0
        ;;
    *)
        printf 'unexpected:%s\n' "$*" >&2
        exit 9
        ;;
esac
SH
    chmod +x "$dir/bin/fake-git"
    printf '#!/bin/sh\nexit 0\n' > "$dir/bin/nonexec-git"
    chmod -x "$dir/bin/nonexec-git"

    (
        export E2E_GIT_BIN="$dir/bin/fake-git"

        # 1. git_help exit 0 -> 0, stdout populated, stderr empty
        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" git_help \
            "$dir/h0-c.out" "$dir/h0-c.err" "$dir/h0-p.out" "$dir/h0-p.err" "" "" "$dir" help0
        [ "$E2E_EVAL_CODE_C" = "0" ] && [ "$E2E_EVAL_CODE_P" = "0" ] || exit 1
        grep -Fq 'usage: git help0' "$dir/h0-c.out" && [ ! -s "$dir/h0-c.err" ] || exit 1
        grep -Fq 'usage: git help0' "$dir/h0-p.out" && [ ! -s "$dir/h0-p.err" ] || exit 1

        # 2. git_help exit 1 with usage -> normalized to 0 on stdout
        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" git_help \
            "$dir/h1-c.out" "$dir/h1-c.err" "$dir/h1-p.out" "$dir/h1-p.err" "" "" "$dir" help1-usage
        [ "$E2E_EVAL_CODE_C" = "0" ] && [ "$E2E_EVAL_CODE_P" = "0" ] || exit 1
        grep -Fq 'usage: git help1-usage' "$dir/h1-c.out" && [ ! -s "$dir/h1-c.err" ] || exit 1

        # 3. git_help exit 129 with Usage: -> normalized to 0 on stdout
        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" git_help \
            "$dir/h129-c.out" "$dir/h129-c.err" "$dir/h129-p.out" "$dir/h129-p.err" "" "" "$dir" help129-usage
        [ "$E2E_EVAL_CODE_C" = "0" ] && [ "$E2E_EVAL_CODE_P" = "0" ] || exit 1
        grep -Fq 'Usage: git help129-usage' "$dir/h129-c.out" && [ ! -s "$dir/h129-c.err" ] || exit 1

        # 4. git_help exit 1 / 129 without usage and exit 2 -> keep status, route output to stderr
        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" git_help \
            "$dir/he1-c.out" "$dir/he1-c.err" "$dir/he1-p.out" "$dir/he1-p.err" "" "" "$dir" help1-err
        [ "$E2E_EVAL_CODE_C" = "1" ] && [ "$E2E_EVAL_CODE_P" = "1" ] || exit 1
        [ ! -s "$dir/he1-c.out" ] && grep -Fq 'not a git command' "$dir/he1-c.err" || exit 1

        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" git_help \
            "$dir/he129-c.out" "$dir/he129-c.err" "$dir/he129-p.out" "$dir/he129-p.err" "" "" "$dir" help129-err
        [ "$E2E_EVAL_CODE_C" = "129" ] && [ "$E2E_EVAL_CODE_P" = "129" ] || exit 1
        [ ! -s "$dir/he129-c.out" ] && grep -Fq 'fatal: unknown option' "$dir/he129-c.err" || exit 1

        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" git_help \
            "$dir/he2-c.out" "$dir/he2-c.err" "$dir/he2-p.out" "$dir/he2-p.err" "" "" "$dir" help2-err
        [ "$E2E_EVAL_CODE_C" = "2" ] && [ "$E2E_EVAL_CODE_P" = "2" ] || exit 1
        [ ! -s "$dir/he2-c.out" ] && grep -Fq 'usage: git help2-err' "$dir/he2-c.err" || exit 1

        # 5. git_help timeout -> 124 preserved on both sides
        E2E_SCENARIO_TIMEOUT=1 e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" git_help \
            "$dir/hto-c.out" "$dir/hto-c.err" "$dir/hto-p.out" "$dir/hto-p.err" "" "" "$dir" help-slow
        [ "$E2E_EVAL_CODE_C" = "124" ] && [ "$E2E_EVAL_CODE_P" = "124" ] || exit 1

        # 6. Simple git direct parallel execution preserves stdout, stderr, quoted args, "$EXPERIMENT_REMOTE", and exit codes
        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'git simple-ok --flag=1 HEAD~1..HEAD' \
            "$dir/s-c.out" "$dir/s-c.err" "$dir/s-p.out" "$dir/s-p.err" "" "" "$dir" simple-ok
        [ "$E2E_EVAL_CODE_C" = "0" ] && [ "$E2E_EVAL_CODE_P" = "0" ] || exit 1
        grep -Fq "repo=$dir/repo-c argc=3 [simple-ok] [--flag=1] [HEAD~1..HEAD]" "$dir/s-c.out" || exit 1
        grep -Fq "repo=$dir/repo-p argc=3 [simple-ok] [--flag=1] [HEAD~1..HEAD]" "$dir/s-p.out" || exit 1
        [ ! -s "$dir/s-c.err" ] && [ ! -s "$dir/s-p.err" ] || exit 1

        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'git simple-ok --format="%(refname) %(objectname)" "Experiment Two <e@x>" "$EXPERIMENT_REMOTE"' \
            "$dir/sq-c.out" "$dir/sq-c.err" "$dir/sq-p.out" "$dir/sq-p.err" "$dir/remote-c.git" "$dir/remote-p.git" "$dir" simple-ok
        [ "$E2E_EVAL_CODE_C" = "0" ] && [ "$E2E_EVAL_CODE_P" = "0" ] || exit 1
        grep -Fq "repo=$dir/repo-c argc=4 [simple-ok] [--format=%(refname) %(objectname)] [Experiment Two <e@x>] [$dir/remote-c.git]" "$dir/sq-c.out" || exit 1
        grep -Fq "repo=$dir/repo-p argc=4 [simple-ok] [--format=%(refname) %(objectname)] [Experiment Two <e@x>] [$dir/remote-p.git]" "$dir/sq-p.out" || exit 1
        [ ! -e "$dir/sq-c.out.started" ] && [ ! -e "$dir/sq-p.out.started" ] || exit 1

        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'git simple-fail arg1' \
            "$dir/sf-c.out" "$dir/sf-c.err" "$dir/sf-p.out" "$dir/sf-p.err" "" "" "$dir" simple-fail
        [ "$E2E_EVAL_CODE_C" = "3" ] && [ "$E2E_EVAL_CODE_P" = "3" ] || exit 1
        grep -Fq 'boom:simple-fail arg1' "$dir/sf-c.err" || exit 1

        # 7. Launch-failure detection on fast paths: unset/missing/non-executable E2E_GIT_BIN and rejecting timeout (125)
        E2E_GIT_BIN="" e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'git simple-ok' \
            "$dir/lu-c.out" "$dir/lu-c.err" "$dir/lu-p.out" "$dir/lu-p.err" "" "" "$dir" simple-ok
        [ "$E2E_EVAL_CODE_C" = "launch-failed:127" ] && [ "$E2E_EVAL_CODE_P" = "launch-failed:127" ] || exit 1

        E2E_GIT_BIN="$dir/bin/missing-git" e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" git_help \
            "$dir/lm-c.out" "$dir/lm-c.err" "$dir/lm-p.out" "$dir/lm-p.err" "" "" "$dir" help0
        [ "$E2E_EVAL_CODE_C" = "launch-failed:127" ] && [ "$E2E_EVAL_CODE_P" = "launch-failed:127" ] || exit 1

        E2E_GIT_BIN="$dir/bin/nonexec-git" e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'git simple-ok' \
            "$dir/ln-c.out" "$dir/ln-c.err" "$dir/ln-p.out" "$dir/ln-p.err" "" "" "$dir" simple-ok
        [ "$E2E_EVAL_CODE_C" = "launch-failed:126" ] && [ "$E2E_EVAL_CODE_P" = "launch-failed:126" ] || exit 1

        PATH="$rejecting_path" e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" git_help \
            "$dir/lr-c.out" "$dir/lr-c.err" "$dir/lr-p.out" "$dir/lr-p.err" "" "" "$dir" help0
        [ "$E2E_EVAL_CODE_C" = "launch-failed:125" ] && [ "$E2E_EVAL_CODE_P" = "launch-failed:125" ] || exit 1
        [ ! -s "$dir/lr-c.out" ] && grep -Fq 'unrecognized option' "$dir/lr-c.err" || exit 1

        PATH="$rejecting_path" e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'git simple-ok' \
            "$dir/lrs-c.out" "$dir/lrs-c.err" "$dir/lrs-p.out" "$dir/lrs-p.err" "" "" "$dir" simple-ok
        [ "$E2E_EVAL_CODE_C" = "launch-failed:125" ] && [ "$E2E_EVAL_CODE_P" = "launch-failed:125" ] || exit 1
        E2E_ROW_PROBLEMS=()
        e2e_check_scenario_codes "$E2E_EVAL_CODE_C" "$E2E_EVAL_CODE_P" "$dir/lrs-c.err" "$dir/lrs-p.err"
        [ "${#E2E_ROW_PROBLEMS[@]}" -eq 1 ] || exit 1

        # 8. Simple git timeout -> 124 preserved on both sides
        E2E_SCENARIO_TIMEOUT=1 e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'git simple-slow' \
            "$dir/sto-c.out" "$dir/sto-c.err" "$dir/sto-p.out" "$dir/sto-p.err" "" "" "$dir" simple-slow
        [ "$E2E_EVAL_CODE_C" = "124" ] && [ "$E2E_EVAL_CODE_P" = "124" ] || exit 1

        # 9. Non-fast-path scenario falls back to parallel e2e_run_eval cleanly
        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'printf "%s:%s:%s:%s\n" "$EXPERIMENT_SIDE" "$EXPERIMENT_REMOTE" "$EXPERIMENT_ROW" "$EXPERIMENT_COMMAND"' \
            "$dir/fb-c.out" "$dir/fb-c.err" "$dir/fb-p.out" "$dir/fb-p.err" "rem-c" "rem-p" "$dir" fallback
        [ "$E2E_EVAL_CODE_C" = "0" ] && [ "$E2E_EVAL_CODE_P" = "0" ] || exit 1
        [ "$(cat "$dir/fb-c.out")" = "colocated:rem-c:$dir:fallback" ] || exit 1
        [ "$(cat "$dir/fb-p.out")" = "plain:rem-p:$dir:fallback" ] || exit 1
        [ ! -e "$dir/fb-c.out.eval-code" ] && [ ! -e "$dir/fb-p.out.eval-code" ] || exit 1

        # 10. Fallback preserves asymmetric exit codes, helpers.sh sourcing, launch-failed:*, and timeout
        e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'if [ "$EXPERIMENT_SIDE" = colocated ]; then exit 7; else expect_exit 1 false && exit 3; fi' \
            "$dir/fba-c.out" "$dir/fba-c.err" "$dir/fba-p.out" "$dir/fba-p.err" "" "" "$dir" fallback-asym
        [ "$E2E_EVAL_CODE_C" = "7" ] && [ "$E2E_EVAL_CODE_P" = "3" ] || exit 1
        [ ! -e "$dir/fba-c.out.eval-code" ] && [ ! -e "$dir/fba-p.out.eval-code" ] || exit 1

        PATH="$rejecting_path" e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'printf "%s\n" "$EXPERIMENT_SIDE"' \
            "$dir/fbl-c.out" "$dir/fbl-c.err" "$dir/fbl-p.out" "$dir/fbl-p.err" "" "" "$dir" fallback-launch
        [ "$E2E_EVAL_CODE_C" = "launch-failed:125" ] && [ "$E2E_EVAL_CODE_P" = "launch-failed:125" ] || exit 1
        [ ! -s "$dir/fbl-c.out.started" ] && [ ! -s "$dir/fbl-p.out.started" ] || exit 1
        [ ! -e "$dir/fbl-c.out.eval-code" ] && [ ! -e "$dir/fbl-p.out.eval-code" ] || exit 1

        # Missing repo on one side triggers launch-failed:99 only on that side via direct fallback
        e2e_run_eval_pair "$dir/repo-c" "$dir/missing-repo" 'printf "%s\n" "$EXPERIMENT_SIDE"' \
            "$dir/fbm-c.out" "$dir/fbm-c.err" "$dir/fbm-p.out" "$dir/fbm-p.err" "" "" "$dir" fallback-missing
        [ "$E2E_EVAL_CODE_C" = "0" ] && [ "$E2E_EVAL_CODE_P" = "launch-failed:99" ] || exit 1
        [ ! -s "$dir/fbm-c.out.started" ] && [ ! -s "$dir/fbm-p.out.started" ] || exit 1
        [ ! -e "$dir/fbm-c.out.eval-code" ] && [ ! -e "$dir/fbm-p.out.eval-code" ] || exit 1

        E2E_SCENARIO_TIMEOUT=1 e2e_run_eval_pair "$dir/repo-c" "$dir/repo-p" 'sleep 10; printf "%s\n" "$EXPERIMENT_SIDE"' \
            "$dir/fbto-c.out" "$dir/fbto-c.err" "$dir/fbto-p.out" "$dir/fbto-p.err" "" "" "$dir" fallback-timeout
        [ "$E2E_EVAL_CODE_C" = "124" ] && [ "$E2E_EVAL_CODE_P" = "124" ] || exit 1
        [ ! -e "$dir/fbto-c.out.eval-code" ] && [ ! -e "$dir/fbto-p.out.eval-code" ] || exit 1
    )
}
if command -v timeout >/dev/null 2>&1; then
    check 'e2e_run_eval_pair normalizes git_help, runs simple git directly, and detects launch failures' run_eval_pair_git_help_and_simple_git
fi

cached_base_drift_ledgers_and_parallel_postchecks() {
    local dir="$tmp/cached-drift-ledgers"
    mkdir -p "$dir/base-colocated" "$dir/base-plain" "$dir/bin" "$dir/work"
    (
        export E2E_WORK="$dir/work" E2E_NULL_INPUT=/dev/null E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"
        command git init -q "$dir/base-colocated"
        command git -C "$dir/base-colocated" config user.name test
        command git -C "$dir/base-colocated" config user.email test@example.com
        printf 'hello\n' > "$dir/base-colocated/a.txt"
        command git -C "$dir/base-colocated" add a.txt
        command git -C "$dir/base-colocated" commit -q -m init
        cp -a "$dir/base-colocated/." "$dir/base-plain/"
        E2E_BASE_COLOCATED="$dir/base-colocated"
        E2E_BASE_PLAIN="$dir/base-plain"

        # Unset E2E_ORD_BIN must still capture file-states and base match flags without failing.
        unset E2E_ORD_BIN
        e2e_capture_base_fingerprints || exit 1
        [ -z "${E2E_BASE_COLOCATED_COMMITS:-}" ] || exit 1
        [ -s "$E2E_BASE_COLOCATED_FILE_STATES" ] || exit 1
        [ "$E2E_BASE_STATE_MATCHES" = "1" ] && [ "$E2E_BASE_CONFIG_HOOKS_MATCH" = "1" ] || exit 1

        # With stub E2E_ORD_BIN, base commit ledger is also captured and reused by e2e_run_drift_row.
        cat > "$dir/bin/ord" <<'EOF'
#!/usr/bin/env bash
case "$1 ${2:-}" in
    "git sync"|"verify ") exit 0 ;;
    "git mapping") git rev-parse HEAD | awk '{ print $1 " rev1" }' ;;
    "log ") printf 'rev1 (git:%s)\n' "$(git rev-parse HEAD | cut -c1-12)" ;;
    *) exit 0 ;;
esac
EOF
        chmod +x "$dir/bin/ord"
        export E2E_ORD_BIN="$dir/bin/ord"
        e2e_capture_base_fingerprints || exit 1
        [ -s "$E2E_BASE_COLOCATED_COMMITS" ] && [ -s "$E2E_BASE_COLOCATED_FILE_STATES" ] || exit 1

        E2E_DRIFT_RESULTS=() E2E_DRIFT_FAILURES=0
        e2e_run_drift_row $'cached-case\tretained\tprintf "step\\n" > b.txt && git add b.txt && git commit -q -m step' 1
        [ "$E2E_DRIFT_FAILURES" -eq 0 ] || exit 1
        cmp -s "$E2E_BASE_COLOCATED_COMMITS" "$E2E_WORK/rows/drift/001-cached-case/commits-before" || exit 1
        cmp -s "$E2E_BASE_COLOCATED_FILE_STATES" "$E2E_WORK/rows/drift/001-cached-case/file-states-before" || exit 1

        # Fallback when cached vars are unset produces byte-identical before ledgers.
        unset E2E_BASE_COLOCATED_COMMITS E2E_BASE_COLOCATED_FILE_STATES
        e2e_run_drift_row $'live-case\tretained\tprintf "step\\n" > b.txt && git add b.txt && git commit -q -m step' 2
        [ "$E2E_DRIFT_FAILURES" -eq 0 ] || exit 1
        cmp -s "$E2E_WORK/rows/drift/001-cached-case/commits-before" "$E2E_WORK/rows/drift/002-live-case/commits-before" || exit 1
        cmp -s "$E2E_WORK/rows/drift/001-cached-case/file-states-before" "$E2E_WORK/rows/drift/002-live-case/file-states-before" || exit 1
    )
}
check 'cached base drift ledgers match live capture and guard unset E2E_ORD_BIN' cached_base_drift_ledgers_and_parallel_postchecks

file_state_ledger_conflict_dedup() {
    local dir="$tmp/ledger-conflict"
    mkdir -p "$dir"
    (
        export E2E_GIT_BIN="${ORD_GIT:-git}"
        export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$dir/gitconfig"
        : > "$GIT_CONFIG_GLOBAL"
        local repo="$dir/repo"
        command git init -q "$repo"
        command git -C "$repo" config user.name test
        command git -C "$repo" config user.email test@example.com
        printf 'base\n' > "$repo/conflict.txt"
        printf 'keep\n' > "$repo/other.txt"
        command git -C "$repo" add conflict.txt other.txt
        command git -C "$repo" commit -q -m base
        command git -C "$repo" checkout -q -b side
        printf 'side\n' > "$repo/conflict.txt"
        command git -C "$repo" commit -q -am side
        command git -C "$repo" checkout -q -
        printf 'main\n' > "$repo/conflict.txt"
        command git -C "$repo" commit -q -am main
        command git -C "$repo" merge -q side >/dev/null 2>&1 || true

        # Tracked-only (no untracked files): 3 staged conflict entries, 1 working entry for conflict.txt.
        e2e_file_state_ledger "$repo" > "$dir/tracked-only" || exit 1
        [ "$(grep -c ' conflict\.txt$' "$dir/tracked-only")" -eq 4 ] || exit 1
        [ "$(grep -c '^I .* conflict\.txt$' "$dir/tracked-only")" -eq 3 ] || exit 1
        [ "$(grep -c '^W .* conflict\.txt$' "$dir/tracked-only")" -eq 1 ] || exit 1

        # With untracked file: merge-sort includes untracked file and keeps conflict deduplicated.
        printf 'untracked\n' > "$repo/aaa-untracked.txt"
        e2e_file_state_ledger "$repo" > "$dir/with-untracked" || exit 1
        grep -Fq ' aaa-untracked.txt' "$dir/with-untracked" || exit 1
        [ "$(grep -c '^W .* conflict\.txt$' "$dir/with-untracked")" -eq 1 ] || exit 1
    )
}
check 'e2e_file_state_ledger deduplicates multi-stage conflict paths with and without untracked files' file_state_ledger_conflict_dedup

# shellcheck source=scripts/experiment-2/selftest-perf-parallel.sh
source scripts/experiment-2/selftest-perf-parallel.sh
