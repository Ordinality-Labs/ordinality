#!/usr/bin/env bash
# Runs the Sign_Action's script, actions/sign/run.sh, on this machine with a
# faked GitHub environment and the Stand_In_Gh first on PATH (signing on-ramp,
# Requirement 13.6). Nothing reaches GitHub: the Stand_In_Gh only records its
# calls, and the script refuses to run if `gh` would resolve to anything else.
#
#   scripts/onramp-action-test.sh [default|strict]
#
# PQVCS_SIGN_BIN may name a built pqvcs-sign; otherwise this builds one.
# Exits non-zero on the first failed check.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(pwd)"
profile="${1:-default}"
case "$profile" in default | strict) ;; *) echo "usage: $0 [default|strict]" >&2; exit 2 ;; esac

if [ -z "${PQVCS_SIGN_BIN-}" ]; then
    cargo build --locked -q -p pqvcs-sign
    PQVCS_SIGN_BIN="$root/target/debug/pqvcs-sign"
fi
bin="$PQVCS_SIGN_BIN"

tmp="$(mktemp -d)"
mkdir -p "$tmp/runner-temp"
trap 'rm -rf "$tmp"' EXIT

# The Stand_In_Gh, taken from the one copy in the CLI tests' helpers.
mkdir -p "$tmp/stand-in/bin"
sed -n '/^pub const STAND_IN_GH_SCRIPT: &str = r#"/,/^"#;$/p' \
    crates/pqvcs-sign/tests/common/mod.rs | sed '1s/.*r#"//; $d' > "$tmp/stand-in/bin/gh-real"
cat > "$tmp/stand-in/bin/gh" <<'EOF'
#!/bin/sh
"$(dirname "$0")/gh-real" "$@"
status=$?
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
if [ "${1-}" = release ] && [ "${2-}" = upload ]; then
    after_dashdash=0
    positional=0
    for arg in "$@"; do
        if [ "$after_dashdash" = 0 ]; then
            [ "$arg" = -- ] && after_dashdash=1
            continue
        fi
        positional=$((positional + 1))
        [ "$positional" = 1 ] && continue
        file=$arg
        case $file in
            '#'*) ;;
            *'#'*) file=${file%%#*} ;;
        esac
        if [ ! -f "$file" ]; then
            printf '%s\n' "stand-in gh: $file does not exist" >&2
            exit 1
        fi
        basename -- "$file" >> "$STAND_IN_GH_RECORD.upload-asset-names"
        sha256sum -- "$file" | awk '{print $1}' >> "$STAND_IN_GH_RECORD.upload-sha256"
    done
fi
exit 0
EOF
chmod 755 "$tmp/stand-in/bin/gh" "$tmp/stand-in/bin/gh-real"
test_path="$tmp/stand-in/bin:$PATH"
if [ "$(PATH="$test_path" command -v gh)" != "$tmp/stand-in/bin/gh" ]; then
    echo "onramp-action-test: gh does not resolve to the Stand_In_Gh; refusing to run" >&2
    exit 1
fi

passed=0
check() {
    local what="$1"
    shift
    if "$@"; then
        passed=$((passed + 1))
        echo "ok: $what"
    else
        echo "FAILED: $what" >&2
        exit 1
    fi
}

# The throwaway key, from keygen, never from a repository secret.
"$bin" keygen --profile "$profile" --out "$tmp/key" > "$tmp/keygen.out"
key="$(cat "$tmp/key")"
key_id="$(awk '/^Created CI signing key/ { print $5 }' "$tmp/keygen.out")"
repo="danielrwhitaker/ordinality"

# A fresh workspace with the test files: random bytes, an empty file, a file
# in a subdirectory and a file whose name starts with '-'.
new_workspace() {
    ws="$tmp/ws-$1"
    mkdir -p "$ws/dist/sub"
    head -c 100000 /dev/urandom > "$ws/dist/random.bin"
    : > "$ws/dist/empty.txt"
    echo "nested" > "$ws/dist/sub/nested.txt"
    echo "dash" > "$ws/dist/-x"
    record="$tmp/record-$1"
    output="$tmp/output-$1"
    : > "$output"
}

# Runs run.sh in the current workspace. Extra VAR=value arguments override
# the defaults: a push to a branch, upload: release, tag onramp-test-v0.
run_action() {
    env -u PQVCS_SIGNING_KEY -u CI -u STAND_IN_GH_NO_RELEASE -u STAND_IN_GH_FAIL \
        PATH="$test_path" \
        STAND_IN_GH_RECORD="$record" \
        PQVCS_SIGN_BIN="$bin" \
        GITHUB_WORKSPACE="$ws" \
        GITHUB_OUTPUT="$output" \
        GITHUB_SERVER_URL=https://github.com \
        GITHUB_REPOSITORY="$repo" \
        GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 \
        GITHUB_RUN_ID=42 \
        GITHUB_RUN_ATTEMPT=1 \
        RUNNER_TEMP="$tmp/runner-temp" \
        GITHUB_EVENT_NAME=push \
        GITHUB_REF_TYPE=branch \
        GITHUB_REF_NAME=onramp-test \
        GH_TOKEN=fake-token \
        INPUT_KEY="$key" \
        INPUT_FILES=$'dist/*\ndist/**/nested.txt\n' \
        INPUT_HASH=sha384 \
        INPUT_TAG=onramp-test-v0 \
        INPUT_UPLOAD=release \
        INPUT_OVERWRITE=false \
        INPUT_DRY_RUN=false \
        INPUT_OUTPUT_DIR= \
        RELEASE_TAG= \
        "$@" \
        bash "$root/actions/sign/run.sh"
}

run_validate_only() {
    env -u PQVCS_SIGNING_KEY -u PQVCS_SIGN_BIN -u CI -u STAND_IN_GH_NO_RELEASE -u STAND_IN_GH_FAIL \
        PATH="$test_path" \
        STAND_IN_GH_RECORD="$record" \
        GITHUB_WORKSPACE="$ws" \
        GITHUB_OUTPUT="$output" \
        GITHUB_SERVER_URL=https://github.com \
        GITHUB_REPOSITORY="$repo" \
        GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 \
        GITHUB_RUN_ID=42 \
        GITHUB_RUN_ATTEMPT=1 \
        RUNNER_TEMP="$tmp/runner-temp" \
        GITHUB_EVENT_NAME=push \
        GITHUB_REF_TYPE=branch \
        GITHUB_REF_NAME=onramp-test \
        INPUT_KEY="$key" \
        INPUT_FILES=$'dist/*\ndist/**/nested.txt\n' \
        INPUT_HASH=sha384 \
        INPUT_TAG=onramp-test-v0 \
        INPUT_UPLOAD=release \
        INPUT_OVERWRITE=false \
        INPUT_DRY_RUN=false \
        INPUT_OUTPUT_DIR= \
        RELEASE_TAG= \
        "$@" \
        bash "$root/actions/sign/run.sh" --validate-only
}

# The recorded gh calls, one per line: arguments, then the env line.
calls() {
    [ -f "$record" ] || return 0
    awk '/^---$/ { print line; line = ""; next } { line = (line == "" ? $0 : line " " $0) }' "$record"
}

no_calls() { [ -z "$(calls)" ]; }
calls_starts_with() { [[ "$(calls)" == "$1"* ]]; }
calls_contains() { [[ "$(calls)" == *"$1"* ]]; }
dash_file_after_separator() { [[ "$(calls)" == *" -- onramp-test-v0 "*"dist/-x.pqsig"* ]]; }
no_key_in_recorded_gh_input() { ! grep -rqF -- "$key" "$tmp"/record-* 2>/dev/null; }
no_key_in_gh_env() { ! calls | grep -v 'PQVCS_SIGNING_KEY=unset INPUT_KEY=unset$' | grep -q .; }
output_value() { awk -v k="$1" '$0 ~ "^"k"=" { sub("^"k"=", ""); print }' "$output"; }
output_lines() {
    awk -v k="$1" '
        $0 ~ "^"k"<<" { d = substr($0, length(k) + 3); inside = 1; next }
        inside && $0 == d { inside = 0; next }
        inside { print }' "$output"
}
expected_sigs="dist/-x.pqsig dist/empty.txt.pqsig dist/random.bin.pqsig dist/sub/nested.txt.pqsig"
sorted_sigs() { output_lines signatures | sort | tr '\n' ' ' | sed 's/ $//'; }
verify_all() {
    local sig
    while IFS= read -r sig; do
        "$bin" verify --key "$key_id" --sig "$ws/$sig" -- "$ws/${sig%.pqsig}" > /dev/null || return 1
    done < <(output_lines signatures)
}
unique_uploaded_assets() {
    local count="$1" duplicates
    [ -f "$record.upload-asset-names" ] || return 1
    [ "$(wc -l < "$record.upload-asset-names")" = "$count" ] || return 1
    duplicates="$(sort "$record.upload-asset-names" | uniq -d)"
    [ -z "$duplicates" ]
}
run_deferred_upload_notice() {
    local cmd
    cmd="$(sed -n 's/^::notice::.*attach them with: //p' "$tmp/log" | tail -n 1)"
    [ -n "$cmd" ] || return 1
    : > "$tmp/deferred-record"
    (cd "$ws" && STAND_IN_GH_RECORD="$tmp/deferred-record" PATH="$test_path" bash -c "$cmd") > /dev/null 2>&1
}
deferred_notice_has_no_runner_temp() {
    local notice
    notice="$(grep '^::notice::' "$tmp/log" | tail -n 1)"
    [ -n "$notice" ] || return 1
    [[ "$notice" != *"$tmp/runner-temp"* ]]
}

# 1. Dry run: signs and verifies, prints the upload command, runs no gh.
new_workspace dry-run
run_action INPUT_DRY_RUN=true > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "dry run runs no gh command" no_calls
check "dry run prints the upload command" grep -q '^dry run: would run: gh release upload --repo danielrwhitaker/ordinality -- onramp-test-v0 ' "$tmp/log"
check "outputs list every signature" test "$(sorted_sigs)" = "$expected_sigs"
check "key-id output is the key's Key_ID" test "$(output_value key-id)" = "$key_id"
check "digests output has one line per file" test "$(output_lines digests | grep -c '^sha384:')" = 4
check "every signature verifies" verify_all

# 2. upload: release records exactly one upload, without --clobber.
new_workspace upload
run_action > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
upload_args="release upload --repo $repo -- onramp-test-v0 $(output_lines signatures | tr '\n' ' ')env PQVCS_SIGNING_KEY=unset INPUT_KEY=unset"
check "exactly one gh call: the upload" test "$(calls)" = "$upload_args"
check "the -x file is passed after --" dash_file_after_separator
check "no gh call has the key in its environment" no_key_in_gh_env
check "every signature verifies" verify_all

# 3. overwrite: true adds --clobber.
new_workspace clobber
run_action INPUT_OVERWRITE=true > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "overwrite adds --clobber" calls_starts_with "release upload --repo $repo --clobber -- onramp-test-v0 "

# 4. A tag push with upload: auto and no release yet: release view only,
#    nothing uploaded, the signatures kept.
new_workspace tag-no-release
run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 \
    STAND_IN_GH_NO_RELEASE=1 > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "only release view was called" test "$(calls)" = "release view --repo $repo -- v9.9 env PQVCS_SIGNING_KEY=unset INPUT_KEY=unset"
check "the notice gives the command for later" grep -q 'no release for tag v9.9 yet' "$tmp/log"
check "the signatures are kept" test -f "$ws/dist/random.bin.pqsig"
check "the kept signatures verify with the pushed tag" "$bin" verify --key "$key_id" --tag v9.9 -- "$ws/dist/random.bin"

# 5. A tag push with upload: auto and a release: view, then upload.
new_workspace tag-release
run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "release view, then release upload" test "$(calls | cut -d' ' -f1-2 | tr '\n' ' ')" = "release view release upload "

# 6. A release event with upload: auto takes the event's tag and uploads.
new_workspace release-event
run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_EVENT_NAME=release RELEASE_TAG=v1.2.3 > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "a release event uploads to its tag" calls_starts_with "release upload --repo $repo -- v1.2.3 "

# 7. upload: auto on a branch push, and upload: none, run no gh.
new_workspace auto-branch
run_action INPUT_UPLOAD=auto > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "auto on a branch push runs no gh" no_calls
new_workspace none
run_action INPUT_UPLOAD=none > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "upload: none runs no gh" no_calls
# A manual run (workflow_dispatch) on a tag ref is not a tag push.
new_workspace dispatch-tag
run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_TYPE=tag \
    GITHUB_REF_NAME=v9.9 > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "auto on a manual run on a tag runs no gh" no_calls
check "auto on a manual run on a tag keeps the signatures" test -f "$ws/dist/random.bin.pqsig"

# 8. An output directory.
new_workspace out-dir
run_action INPUT_UPLOAD=none INPUT_OUTPUT_DIR=sigs INPUT_FILES='dist/random.bin' > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "output-dir holds the signature" test -f "$ws/sigs/random.bin.pqsig"

new_workspace duplicate-globs
echo "zip" > "$ws/dist/app.zip"
run_action INPUT_UPLOAD=none INPUT_FILES=$'dist/*\n./dist/*.zip\ndist//*.zip\n' > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "equivalent glob spellings sign one file once" test "$(output_lines signatures | grep 'app\.zip\.pqsig')" = "dist/app.zip.pqsig"
check "equivalent glob spellings keep verifiable signatures" verify_all

new_workspace hash-mark
echo "hash" > "$ws/dist/app#1.zip"
run_action INPUT_FILES='dist/app#1.zip' INPUT_OUTPUT_DIR='out#sigs' > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
expected="$(sha256sum -- "$ws/out#sigs/app#1.zip.pqsig" | awk '{print $1}')"
check "the upload reads the # signature bytes" test "$(cat "$record.upload-sha256")" = "$expected"
check "a # path uses an unambiguous path with the basename as label" calls_contains "/app%231.zip.pqsig#app#1.zip.pqsig"

new_workspace hash-asset-collision
echo "hash" > "$ws/dist/app#1.zip"
echo "escaped" > "$ws/dist/app%231.zip"
run_action INPUT_FILES=$'dist/app#1.zip\ndist/app%231.zip' > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "a # name and its escaped twin upload as distinct assets" unique_uploaded_assets 2

new_workspace deferred-hash-upload
echo "hash" > "$ws/dist/app#1.zip"
run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 \
    INPUT_FILES='dist/app#1.zip' STAND_IN_GH_NO_RELEASE=1 > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "the deferred upload notice has no RUNNER_TEMP path" deferred_notice_has_no_runner_temp
check "the deferred upload notice reminds about job end and upload-artifact" grep -q 'runner files disappear after the job ends.*actions/upload-artifact' "$tmp/log"
check "the deferred upload command works after the step exits" run_deferred_upload_notice

new_workspace deferred-duplicate-basename
mkdir -p "$ws/dist/a" "$ws/dist/b"
echo "a" > "$ws/dist/a/app.zip"
echo "b" > "$ws/dist/b/app.zip"
run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 \
    INPUT_FILES=$'dist/a/app.zip\ndist/b/app.zip' STAND_IN_GH_NO_RELEASE=1 > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "deferred duplicate basenames notice has no RUNNER_TEMP path" deferred_notice_has_no_runner_temp
check "deferred duplicate basenames upload command works from workspace" run_deferred_upload_notice

new_workspace deferred-hash-outdir
echo "hash" > "$ws/dist/app#1.zip"
run_action INPUT_UPLOAD=auto INPUT_TAG= GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v9.9 \
    INPUT_FILES='dist/app#1.zip' INPUT_OUTPUT_DIR='out#sigs' STAND_IN_GH_NO_RELEASE=1 > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "deferred # output-dir notice has no RUNNER_TEMP path" deferred_notice_has_no_runner_temp
check "deferred # output-dir upload command works from workspace" run_deferred_upload_notice

# 8a. Paths starting with '-': a file at the workspace root, so its
#     signature path is '-y.pqsig', and an output directory '-sigs'.
new_workspace leading-dash
echo "dash at the root" > "$ws/-y"
run_action INPUT_UPLOAD=none INPUT_FILES='-y' > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "a root file named -y is signed and self-verified" test -f "$ws/-y.pqsig"
run_action INPUT_UPLOAD=none INPUT_OUTPUT_DIR=-sigs INPUT_FILES='-y' > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "an output directory named -sigs works" test -f "$ws/-sigs/-y.pqsig"

# 9. Pre-flight validation (--validate-only) without PQVCS_SIGN_BIN.
new_workspace validate-only-ok
run_validate_only > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
check "validate-only succeeds without PQVCS_SIGN_BIN" test ! -e "$ws/dist/random.bin.pqsig"
check "validate-only runs no gh" no_calls

new_workspace validate-only-bad-key
if run_validate_only INPUT_KEY= > "$tmp/log" 2>&1; then echo "FAILED: validate-only empty key fails" >&2; exit 1; fi
check "validate-only rejects empty key without PQVCS_SIGN_BIN" grep -q 'pqvcs-sign setup-ci' "$tmp/log"

new_workspace validate-only-bad-hash
if run_validate_only INPUT_HASH=sha256 > "$tmp/log" 2>&1; then echo "FAILED: validate-only invalid hash fails" >&2; exit 1; fi
check "validate-only rejects invalid hash without PQVCS_SIGN_BIN" grep -q "hash must be sha384 or sha512, not 'sha256'" "$tmp/log"

new_workspace validate-only-bad-upload
if run_validate_only INPUT_UPLOAD=always > "$tmp/log" 2>&1; then echo "FAILED: validate-only invalid upload fails" >&2; exit 1; fi
check "validate-only rejects invalid upload without PQVCS_SIGN_BIN" grep -q "upload must be auto, release or none, not 'always'" "$tmp/log"

new_workspace validate-only-bad-overwrite
if run_validate_only INPUT_OVERWRITE=yes > "$tmp/log" 2>&1; then echo "FAILED: validate-only invalid overwrite fails" >&2; exit 1; fi
check "validate-only rejects invalid overwrite without PQVCS_SIGN_BIN" grep -q "overwrite must be true or false, not 'yes'" "$tmp/log"

new_workspace validate-only-bad-dry-run
if run_validate_only INPUT_DRY_RUN=yes > "$tmp/log" 2>&1; then echo "FAILED: validate-only invalid dry-run fails" >&2; exit 1; fi
check "validate-only rejects invalid dry-run without PQVCS_SIGN_BIN" grep -q "dry-run must be true or false, not 'yes'" "$tmp/log"

new_workspace validate-only-no-tag
if run_validate_only INPUT_TAG= > "$tmp/log" 2>&1; then echo "FAILED: validate-only missing release tag fails" >&2; exit 1; fi
check "validate-only rejects missing release tag without PQVCS_SIGN_BIN" grep -q 'upload is release but no release tag was found' "$tmp/log"

new_workspace validate-only-unmatched
if run_validate_only INPUT_FILES=$'dist/*\nnothing/*.zip' > "$tmp/log" 2>&1; then echo "FAILED: validate-only unmatched glob fails" >&2; exit 1; fi
check "validate-only rejects unmatched glob without PQVCS_SIGN_BIN" grep -q "the pattern 'nothing/\*.zip' matches no regular file" "$tmp/log"

# 10. Failures.
new_workspace empty-key
if run_action INPUT_KEY= > "$tmp/log" 2>&1; then echo "FAILED: an empty key fails" >&2; exit 1; fi
check "an empty key names setup-ci" grep -q 'pqvcs-sign setup-ci' "$tmp/log"
check "an empty key signs nothing" test ! -e "$ws/dist/random.bin.pqsig"

new_workspace unmatched
if run_action INPUT_FILES=$'dist/*\nnothing/*.zip' > "$tmp/log" 2>&1; then echo "FAILED: an unmatched pattern fails" >&2; exit 1; fi
check "an unmatched pattern is named" grep -q "the pattern 'nothing/\*.zip' matches no regular file" "$tmp/log"
check "an unmatched pattern signs nothing" test ! -e "$ws/dist/random.bin.pqsig"

new_workspace no-tag
if run_action INPUT_TAG= > "$tmp/log" 2>&1; then echo "FAILED: upload: release without a tag fails" >&2; exit 1; fi
check "upload: release without a tag fails before signing" test ! -e "$ws/dist/random.bin.pqsig"

new_workspace upload-fails
if run_action STAND_IN_GH_FAIL="release upload" > "$tmp/log" 2>&1; then echo "FAILED: a failed upload fails" >&2; exit 1; fi
check "a failed upload names the tag and the fix" grep -q 'could not attach signatures to release onramp-test-v0: create the release before this step, or use upload: none' "$tmp/log"

# 10. A changed file and an unpinned Key_ID are rejected (exit 1).
new_workspace tamper
run_action INPUT_UPLOAD=none > "$tmp/log" 2>&1 || { cat "$tmp/log"; exit 1; }
"$bin" keygen --profile "$profile" --out "$tmp/other-key" > "$tmp/other.out"
other_id="$(awk '/^Created CI signing key/ { print $5 }' "$tmp/other.out")"
set +e
"$bin" verify --key "$other_id" -- "$ws/dist/random.bin" 2> /dev/null
unpinned=$?
echo "changed" >> "$ws/dist/random.bin"
"$bin" verify --key "$key_id" -- "$ws/dist/random.bin" 2> /dev/null
changed=$?
set -e
check "an unpinned Key_ID exits 1" test "$unpinned" = 1
check "a changed file exits 1" test "$changed" = 1

# The key never reached a file other than the throwaway key file.
check "the key is in no recorded gh input" no_key_in_recorded_gh_input

echo "onramp-action-test ($profile profile): all $passed checks passed"
