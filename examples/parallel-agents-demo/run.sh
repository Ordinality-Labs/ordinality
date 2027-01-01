#!/usr/bin/env bash
# Self-contained runnable demo of Ordinality parallel workspaces, reusable
# agent.profile.<name>.* guardrails, out-of-scope refusal with zero Git
# mutations, offline .ocp proof verification, and one-command ord undo --run.
#
# Operates exclusively in a temporary directory with a disposable ORD_KEY_DIR
# and never mutates the caller's repository or real key store.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
STARTER_DIR="$SCRIPT_DIR/starter"

ORD_BIN="${ORD_BIN:-${ORD:-}}"

usage() {
    cat <<'EOF'
Usage: bash examples/parallel-agents-demo/run.sh [--ord <path-to-ord-binary>]

Runs a disposable local sandbox demonstrating:
  1. Git-colocated repository setup with starter files
  2. Reusable agent.profile.<name>.* guardrail profiles
  3. Two parallel scoped agents across linked `ord workspace` directories
  4. Out-of-scope refusal with zero Git or Ordinality history mutations
  5. Portable `.ocp` proof creation and offline verification
  6. One-command rollback via `ord undo --run <prefix> --yes`
EOF
}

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
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

resolve_ord_bin() {
    if [[ -n "$ORD_BIN" ]]; then
        if [[ "$ORD_BIN" != /* ]]; then
            ORD_BIN="$(cd "$(dirname "$ORD_BIN")" && pwd)/$(basename "$ORD_BIN")"
        fi
        return 0
    fi

    local candidate
    for candidate in \
        "$REPO_ROOT/target/release-dist/ord" \
        "$REPO_ROOT/target/release/ord" \
        "$REPO_ROOT/target/debug/ord"; do
        if [[ -x "$candidate" ]]; then
            ORD_BIN="$candidate"
            return 0
        fi
    done

    for candidate in ordinality ord; do
        if command -v "$candidate" >/dev/null 2>&1; then
            ORD_BIN="$(command -v "$candidate")"
            return 0
        fi
    done

    echo "error: could not locate an executable 'ord' or 'ordinality' binary." >&2
    echo "hint: build locally with 'cargo build --locked -p pqvcs-cli' or pass --ord <path>." >&2
    exit 1
}

resolve_ord_bin

if [[ ! -x "$ORD_BIN" ]]; then
    echo "error: ord binary not found or not executable: $ORD_BIN" >&2
    exit 1
fi

if [[ ! -d "$STARTER_DIR" ]]; then
    echo "error: starter directory not found: $STARTER_DIR" >&2
    exit 1
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ord-parallel-agents-demo.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

export HOME="$TMP_ROOT/home"
export XDG_CONFIG_HOME="$TMP_ROOT/xdg-config"
export XDG_DATA_HOME="$TMP_ROOT/xdg-data"
export ORD_KEY_DIR="$TMP_ROOT/ord-keys"
unset PQVCS_KEY_DIR ORD_CONFIG_HOME
export ORD="$ORD_BIN"
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$ORD_KEY_DIR" "$TMP_ROOT/repo"
chmod 700 "$ORD_KEY_DIR"

echo "==> Using ord binary: $ORD"
echo "==> Disposable workspace: $TMP_ROOT"

if [[ -n "${CI:-}" && -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns && "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" != "0" ]] && command -v sudo >/dev/null 2>&1; then
    sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || true
fi

echo ""
echo "==> 1. Initialize temporary Git-colocated Ordinality repository"
cp -R "$STARTER_DIR/." "$TMP_ROOT/repo/"
cd "$TMP_ROOT/repo"
git init -q -b main
git config user.name "Ordinality Demo"
git config user.email "demo@example.invalid"
git add .
git commit -q -m "initial starter files"
"$ORD" init

echo ""
echo "==> 2. Configure reusable guardrail profiles (agent.profile.<name>.*)"
"$ORD" config set agent.profile.backend.name backend-bot
"$ORD" config set agent.profile.backend.hours 2
"$ORD" config set agent.profile.backend.scope "src/**"
"$ORD" config set agent.profile.backend.deny_paths "src/secrets/**,.env*"

"$ORD" config set agent.profile.docs.name docs-bot
"$ORD" config set agent.profile.docs.hours 2
"$ORD" config set agent.profile.docs.scope "docs/**"

"$ORD" agent policy --profile backend
echo "---"
"$ORD" agent policy --profile docs

echo ""
echo "==> 3. Run scoped agents across primary and linked workspaces"
"$ORD" agent --profile backend --allow-env ORD -m "add multiply helper" -- \
    sh -c 'printf "\npub fn mul(a: i32, b: i32) -> i32 {\n    a * b\n}\n" > src/math.rs && "$ORD" save -m "add multiply helper"'

if [[ ! -f "$TMP_ROOT/repo/src/math.rs" ]]; then
    echo "error: expected backend agent to create src/math.rs" >&2
    exit 1
fi

"$ORD" workspace add ../agent-docs --name docs
"$ORD" workspace list

(
    cd "$TMP_ROOT/agent-docs"
    "$ORD" workspace update-stale
    "$ORD" agent --profile docs --allow-env ORD -m "document parallel agents" -- \
        sh -c 'printf "\n## Parallel runs\n\nEach agent works inside its own linked workspace.\n" >> docs/guide.md && "$ORD" save -m "document parallel agents"'
)

if ! grep -q "Parallel runs" "$TMP_ROOT/agent-docs/docs/guide.md"; then
    echo "error: expected docs agent to update docs/guide.md" >&2
    exit 1
fi

"$ORD" workspace forget docs

echo ""
echo "==> 4. Demonstrate out-of-scope refusal with zero Git mutations"
cd "$TMP_ROOT/repo"
git_head_before="$(git rev-parse HEAD)"
ord_log_before="$("$ORD" log)"

set +e
refusal_out="$("$ORD" agent --profile backend --allow-env ORD -m "attempt secret write" -- \
    sh -c 'mkdir -p src/secrets && printf "top-secret-token\n" > src/secrets/token.txt && "$ORD" save -m "leak secret"' 2>&1)"
refusal_rc=$?
set -e

echo "$refusal_out"
if [[ "$refusal_rc" -ne 1 ]]; then
    echo "error: expected out-of-scope agent run to exit 1, got $refusal_rc" >&2
    exit 1
fi
if [[ "$refusal_out" != *"path(s) out of delegation scope: src/secrets/token.txt"* ]]; then
    echo "error: expected delegation scope refusal for src/secrets/token.txt" >&2
    exit 1
fi
if [[ "$refusal_out" == *"kept on disk"* ]]; then
    echo "error: unexpected 'kept on disk' hint under automatic revert policy" >&2
    exit 1
fi
if [[ "$refusal_out" != *"ord: automatically reverted out-of-scope path(s): src/secrets/token.txt"* ]]; then
    echo "error: expected automatic revert confirmation for src/secrets/token.txt" >&2
    exit 1
fi

git_head_after="$(git rev-parse HEAD)"
ord_log_after="$("$ORD" log)"
if [[ "$git_head_before" != "$git_head_after" ]]; then
    echo "error: Git HEAD moved during refused out-of-scope agent run" >&2
    exit 1
fi
if [[ "$ord_log_before" != "$ord_log_after" ]]; then
    echo "error: Ordinality history changed during refused out-of-scope agent run" >&2
    exit 1
fi
if [[ -e "$TMP_ROOT/repo/src/secrets/token.txt" ]]; then
    echo "error: expected src/secrets/token.txt to be automatically reverted by ord agent" >&2
    exit 1
fi
echo "Verified: Git HEAD ($git_head_after) and Ordinality history unchanged, and src/secrets/token.txt auto-reverted."

echo ""
echo "==> 5. Create and verify a portable .ocp proof bundle offline"
printf 'release checklist verified\n' > "$TMP_ROOT/repo/NOTES.md"
"$ORD" proof create -m "add release checklist" --output "$TMP_ROOT/release-checklist.ocp"

mkdir -p "$TMP_ROOT/offline-verifier"
cp "$TMP_ROOT/release-checklist.ocp" "$TMP_ROOT/offline-verifier/copied-proof.ocp"
cp -R "$TMP_ROOT/repo/.ord/signers" "$TMP_ROOT/offline-verifier/signers"

verify_out="$(cd "$TMP_ROOT/offline-verifier" && "$ORD" proof verify --trust-anchors signers copied-proof.ocp)"
echo "$verify_out"
if [[ "$verify_out" != *"proof accepted"* ]]; then
    echo "error: expected offline proof verification to accept copied-proof.ocp" >&2
    exit 1
fi

echo ""
echo "==> 6. Roll back the accepted backend agent run with ord undo --run"
cd "$TMP_ROOT/repo"
agent_list_out="$("$ORD" agent list)"
echo "$agent_list_out"

backend_run_id="$(printf '%s\n' "$agent_list_out" | awk '$2 == "ended" && $0 ~ /local:backend-bot/ { print $1; exit }')"
if [[ -z "$backend_run_id" ]]; then
    echo "error: could not find ended local:backend-bot run in ord agent list" >&2
    exit 1
fi

"$ORD" undo --run "$backend_run_id" --yes
if [[ -e "$TMP_ROOT/repo/src/math.rs" ]]; then
    echo "error: expected src/math.rs to be removed after ord undo --run $backend_run_id" >&2
    exit 1
fi
echo "Verified: src/math.rs removed by ord undo --run $backend_run_id."

echo ""
echo "Parallel agents demo passed."
