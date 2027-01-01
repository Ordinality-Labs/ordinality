#!/usr/bin/env bash
# Automated doc-smoke test for docs/guides/tutorial.md (Steps 1-5 end to end,
# including Step 3's ord redo + cleanup ord undo before Step 4's scoped agent).
set -euo pipefail

ORD_BIN="${ORD:-target/debug/ord}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ord)
            if [[ $# -lt 2 ]]; then
                echo "error: --ord requires a path argument" >&2
                exit 2
            fi
            ORD_BIN="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--ord <path-to-ord-binary>]"
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$ORD_BIN" != /* ]]; then
    ORD_BIN="$(cd "$(dirname "$ORD_BIN")" && pwd)/$(basename "$ORD_BIN")"
fi

if [[ ! -x "$ORD_BIN" ]]; then
    echo "error: ord binary not found or not executable: $ORD_BIN" >&2
    exit 1
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ord-tutorial-smoke.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

export HOME="$TMP_ROOT/home"
export XDG_CONFIG_HOME="$TMP_ROOT/xdg-config"
export XDG_DATA_HOME="$TMP_ROOT/xdg-data"
export ORD_KEY_DIR="$TMP_ROOT/ord-keys"
unset PQVCS_KEY_DIR ORD_CONFIG_HOME
export ORD="$ORD_BIN"
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$ORD_KEY_DIR" "$TMP_ROOT/ord-tutorial"
chmod 700 "$ORD_KEY_DIR"

git config --global user.name "Ordinality Smoke"
git config --global user.email "smoke@example.com"
git config --global init.defaultBranch main

cd "$TMP_ROOT/ord-tutorial"

if [[ -n "${CI:-}" && -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns && "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" != "0" ]] && command -v sudo >/dev/null 2>&1; then
    sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || true
fi

echo "==> Step 1: Initialize colocated repository (ord init)"
"$ORD" init

echo "==> Step 2: Edit files and save without staging (ord save)"
mkdir -p src
printf 'fn greet() -> &str { "hello" }\n' > src/lib.rs
"$ORD" status
"$ORD" diff
"$ORD" save -m "add greet helper"
"$ORD" log

echo "==> Step 3: Undo and redo operations (ord undo / ord redo)"
printf 'temporary scratch\n' > scratch.txt
"$ORD" save -m "accidental scratch file"
"$ORD" undo
if [[ ! -e scratch.txt ]]; then
    echo "error: expected scratch.txt to remain on disk after first ord undo" >&2
    exit 1
fi
"$ORD" undo
if [[ -e scratch.txt ]]; then
    echo "error: expected scratch.txt to be removed after second ord undo" >&2
    exit 1
fi
"$ORD" op log
"$ORD" redo
if [[ ! -e scratch.txt ]]; then
    echo "error: expected scratch.txt to be restored by ord redo" >&2
    exit 1
fi
"$ORD" undo
if [[ -e scratch.txt ]]; then
    echo "error: expected scratch.txt to be absent before Step 4 after cleanup ord undo" >&2
    exit 1
fi

echo "==> Step 4: Run a scoped coding agent (ord agent)"
"$ORD" agent --name coder --scope "src/**" --deny-path "src/secrets/**" --allow-env ORD -m "add math helper" -- \
    sh -c 'printf "fn add(a: i32, b: i32) -> i32 { a + b }\n" >> src/lib.rs && "$ORD" save -m "add math helper"'

set +e
refusal_out="$("$ORD" agent --name coder --scope "src/**" --deny-path "src/secrets/**" --allow-env ORD -- \
    sh -c 'mkdir -p src/secrets && printf "top-secret\n" > src/secrets/key.txt && "$ORD" save -m "leak secret"' 2>&1)"
refusal_rc=$?
set -e

if [[ "$refusal_rc" -ne 1 ]]; then
    echo "error: expected out-of-scope agent run to exit 1, got $refusal_rc" >&2
    echo "$refusal_out" >&2
    exit 1
fi
if [[ "$refusal_out" != *"path(s) out of delegation scope: src/secrets/key.txt"* ]]; then
    echo "error: expected out-of-scope refusal message for src/secrets/key.txt" >&2
    echo "$refusal_out" >&2
    exit 1
fi
if [[ -e src/secrets/key.txt ]]; then
    echo "error: expected src/secrets/key.txt to be automatically reverted by ord agent" >&2
    exit 1
fi

agent_list_out="$("$ORD" agent list)"
if [[ "$agent_list_out" != *"ended"* || "$agent_list_out" != *"failed(1)"* ]]; then
    echo "error: expected both ended and failed(1) runs in ord agent list" >&2
    echo "$agent_list_out" >&2
    exit 1
fi

accepted_run_id="$(printf '%s\n' "$agent_list_out" | awk '$2 == "ended" { print $1; exit }')"
if [[ -z "$accepted_run_id" ]]; then
    echo "error: could not locate accepted run ID in ord agent list" >&2
    exit 1
fi

"$ORD" undo --run "$accepted_run_id" --dry-run
"$ORD" undo --run "$accepted_run_id" --yes

if grep -q 'fn add(' src/lib.rs; then
    echo "error: expected accepted agent edit to be rolled back by ord undo --run" >&2
    exit 1
fi
if ! grep -q 'fn greet(' src/lib.rs; then
    echo "error: expected original src/lib.rs greet helper to remain after ord undo --run" >&2
    exit 1
fi

echo "==> Step 5: Create and verify a portable proof bundle (ord proof verify)"
printf 'release notes\n' > NOTES.md
"$ORD" proof create -m "add release notes" --output notes.ocp
"$ORD" proof show notes.ocp
verify_out="$("$ORD" proof verify --repo . notes.ocp)"
if [[ "$verify_out" != *"proof accepted"* ]]; then
    echo "error: expected proof accepted from ord proof verify --repo ., got: $verify_out" >&2
    exit 1
fi
"$ORD" verify

echo "Tutorial doc smoke test passed."
