#!/usr/bin/env bash
# Automated doc-smoke test for README.md's Quick terminal walkthrough and
# docs/guides/agent-workflows.md (scoped refusal, profile resolution, and
# linked workspace runs).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
README_PATH="$REPO_ROOT/README.md"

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

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ord-agent-workflows-smoke.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

export HOME="$TMP_ROOT/home"
export XDG_CONFIG_HOME="$TMP_ROOT/xdg-config"
export XDG_DATA_HOME="$TMP_ROOT/xdg-data"
export ORD_KEY_DIR="$TMP_ROOT/ord-keys"
unset PQVCS_KEY_DIR ORD_CONFIG_HOME
export ORD="$ORD_BIN"
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$ORD_KEY_DIR" "$TMP_ROOT/repo"
chmod 700 "$ORD_KEY_DIR"

cd "$TMP_ROOT/repo"
git init -q -b main
git config user.name "Ordinality Smoke"
git config user.email "smoke@example.com"

if [[ -n "${CI:-}" && -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns && "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" != "0" ]] && command -v sudo >/dev/null 2>&1; then
    sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || true
fi

echo "==> 1. Initialize colocated repository"
"$ORD" init

echo "==> 1b. Verify default ord agent policy output and reject nonexistent --remote-actions flag"
default_policy_out="$("$ORD" agent policy)"
if ! printf '%s\n' "$default_policy_out" | grep -Eq 'remote_actions:[[:space:]]+prompt\b'; then
    echo "error: expected default ord agent policy to report remote_actions: prompt" >&2
    echo "$default_policy_out" >&2
    exit 1
fi
if ! printf '%s\n' "$default_policy_out" | grep -Eq 'sandbox:[[:space:]]+workspace\b'; then
    echo "error: expected default ord agent policy to report sandbox: workspace" >&2
    echo "$default_policy_out" >&2
    exit 1
fi
if ! printf '%s\n' "$default_policy_out" | grep -Eq 'network:[[:space:]]+off\b'; then
    echo "error: expected default ord agent policy to report network: off" >&2
    echo "$default_policy_out" >&2
    exit 1
fi

set +e
bad_flag_out="$("$ORD" agent --remote-actions deny -- true 2>&1)"
bad_flag_rc=$?
set -e
if [[ "$bad_flag_rc" -eq 0 ]]; then
    echo "error: expected ord agent --remote-actions to be rejected, but it exited 0" >&2
    echo "$bad_flag_out" >&2
    exit 1
fi
if [[ "$bad_flag_out" != *"--remote-actions"* ]]; then
    echo "error: expected rejection output to mention --remote-actions" >&2
    echo "$bad_flag_out" >&2
    exit 1
fi

echo "==> 1c. Verify README.md Quick terminal walkthrough parity"
if [[ ! -f "$README_PATH" ]]; then
    echo "error: README.md not found at expected repo root: $README_PATH" >&2
    exit 1
fi

readme_agent_cmds=()
while IFS= read -r cmd_line; do
    readme_agent_cmds+=("$cmd_line")
done < <(
    awk '
        /^## Quick terminal walkthrough[[:space:]]*$/ { in_section = 1; next }
        in_section && /^```console[[:space:]]*$/ { in_console = 1; next }
        in_console && /^```[[:space:]]*$/ { exit }
        in_console && /^\$ ("\$\{?ORD\}?"|ord)[[:space:]]+agent([[:space:]]|$)/ && $0 !~ /^\$ ("\$\{?ORD\}?"|ord)[[:space:]]+agent[[:space:]]+(list|show|policy|diff|review|help)([[:space:]]|$)/ {
            sub(/^\$[[:space:]]+/, "")
            print
        }
    ' "$README_PATH"
)

if [[ "${#readme_agent_cmds[@]}" -lt 2 ]]; then
    echo "error: expected at least 2 ord agent commands in README.md Quick terminal walkthrough, found ${#readme_agent_cmds[@]}" >&2
    exit 1
fi

for cmd in "${readme_agent_cmds[@]}"; do
    if [[ "$cmd" != *" -- "* ]]; then
        echo "error: README.md walkthrough agent command missing ' -- ' separator: $cmd" >&2
        exit 1
    fi
    cmd_opts="${cmd%% -- *}"
    cmd_child="${cmd#* -- }"
    if [[ "$cmd_child" == *'$ORD'* || "$cmd_child" == *'${ORD}'* ]]; then
        if ! printf '%s\n' "$cmd_opts" | grep -Eq '(^|[[:space:]])--allow-env([[:space:]]+|=)ORD([[:space:]]|$)'; then
            echo "error: README.md walkthrough agent command references \$ORD inside sandboxed child without --allow-env ORD: $cmd" >&2
            exit 1
        fi
    fi
done

readme_accepted_cmd="${readme_agent_cmds[0]}"
readme_refused_cmd="${readme_agent_cmds[1]}"
readme_refused_cmd="${readme_refused_cmd%; echo \"exit=\$?\"}"

if [[ "$readme_accepted_cmd" != *"src/lib.rs"* ]]; then
    echo "error: expected first README.md walkthrough agent command to target src/lib.rs: $readme_accepted_cmd" >&2
    exit 1
fi
if [[ "$readme_refused_cmd" != *"src/secrets/key.txt"* ]]; then
    echo "error: expected second README.md walkthrough agent command to target src/secrets/key.txt: $readme_refused_cmd" >&2
    exit 1
fi

echo "==> 2. Accepted path-scoped agent edit (src/** minus src/secrets/**, from README.md)"
bash -euo pipefail -c "$readme_accepted_cmd"

git_head_before="$(git rev-parse HEAD)"
ord_log_before="$("$ORD" log)"

echo "==> 3. Refused out-of-scope agent edit (src/secrets/key.txt, from README.md)"
set +e
refusal_out="$(bash -euo pipefail -c "$readme_refused_cmd" 2>&1)"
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

if [[ -e src/secrets/key.txt ]]; then
    echo "error: expected src/secrets/key.txt to be automatically reverted by ord agent" >&2
    exit 1
fi

echo "==> 4. Proof bundle creation and offline verification"
"$ORD" proof create --revision @- --output change.ocp
verify_default_out="$("$ORD" proof verify change.ocp)"
if [[ "$verify_default_out" != *"proof accepted"* ]]; then
    echo "error: expected proof accepted with default auto-repo verification, got: $verify_default_out" >&2
    exit 1
fi
set +e
missing_anchors_out="$("$ORD" proof verify --no-auto-repo change.ocp 2>&1)"
missing_anchors_rc=$?
set -e
if [[ "$missing_anchors_rc" -ne 1 ]]; then
    echo "error: expected ord proof verify --no-auto-repo without trust anchors to exit 1, got $missing_anchors_rc" >&2
    echo "$missing_anchors_out" >&2
    exit 1
fi
if [[ "$missing_anchors_out" != *"--trust-anchors <PATH>"* || "$missing_anchors_out" != *"--repo <PATH>"* ]]; then
    echo "error: expected missing trust-anchor guidance naming --trust-anchors <PATH> and --repo <PATH>" >&2
    echo "$missing_anchors_out" >&2
    exit 1
fi
if [[ "$missing_anchors_out" == *"resign-action"* ]]; then
    echo "error: missing trust-anchor refusal must not suggest resign-action" >&2
    echo "$missing_anchors_out" >&2
    exit 1
fi
verify_out="$("$ORD" proof verify --repo . change.ocp)"
if [[ "$verify_out" != *"proof accepted"* ]]; then
    echo "error: expected proof accepted with --repo ., got: $verify_out" >&2
    exit 1
fi
verify_anchors_out="$("$ORD" proof verify --trust-anchors .ord/signers change.ocp)"
if [[ "$verify_anchors_out" != *"proof accepted"* ]]; then
    echo "error: expected proof accepted with --trust-anchors .ord/signers, got: $verify_anchors_out" >&2
    exit 1
fi
rm -f change.ocp

echo "==> 5. Inspect agent runs and roll back accepted run"
agent_list_out="$("$ORD" agent list)"
if [[ "$agent_list_out" != *"failed(1)"* || "$agent_list_out" != *"ended"* ]]; then
    echo "error: expected both failed(1) and ended runs in ord agent list" >&2
    echo "$agent_list_out" >&2
    exit 1
fi

accepted_run_id="$(printf '%s\n' "$agent_list_out" | awk '$2 == "ended" { print $1; exit }')"
if [[ -z "$accepted_run_id" ]]; then
    echo "error: could not locate accepted run ID in ord agent list" >&2
    exit 1
fi

show_out="$("$ORD" agent show "$accepted_run_id")"
if [[ "$show_out" != *"scope:      src/**"* || "$show_out" != *"deny:       src/secrets/**"* ]]; then
    echo "error: ord agent show missing expected scope/deny metadata" >&2
    echo "$show_out" >&2
    exit 1
fi

"$ORD" undo --run "$accepted_run_id" --yes
if [[ -e src/lib.rs ]]; then
    echo "error: expected src/lib.rs to be removed by ord undo --run" >&2
    exit 1
fi

echo "==> 6. Configure reusable guardrail profile and verify resolution"
"$ORD" config set agent.profile.backend.name backend-bot
"$ORD" config set agent.profile.backend.hours 2
"$ORD" config set agent.profile.backend.scope "src/**,tests/**"
"$ORD" config set agent.profile.backend.deny_paths "src/secrets/**,.env*"

policy_out="$("$ORD" agent policy --profile backend)"
for expected in \
    "profile:    backend" \
    "name:       backend-bot" \
    "hours:      2" \
    "scope:      src/**, tests/**" \
    "src/secrets/**" \
    ".env*"; do
    if [[ "$policy_out" != *"$expected"* ]]; then
        echo "error: ord agent policy --profile backend missing '$expected'" >&2
        echo "$policy_out" >&2
        exit 1
    fi
done

"$ORD" agent --profile backend --allow-env ORD -m "profile check" -- \
    sh -c 'mkdir -p src && printf "pub fn ok() {}\n" > src/profile_ok.rs && "$ORD" save -m "profile check"'

echo "==> 7. Linked workspace parallel agent workflow"
"$ORD" workspace add ../agent-docs --name docs
ws_list_before="$("$ORD" workspace list)"
if [[ "$ws_list_before" != *"default:"* || "$ws_list_before" != *"docs:"* ]]; then
    echo "error: expected default and docs in ord workspace list" >&2
    echo "$ws_list_before" >&2
    exit 1
fi

(
    cd ../agent-docs
    "$ORD" workspace update-stale
    "$ORD" agent --name docs-bot --scope "docs/**" --allow-env ORD -m "add docs" -- \
        sh -c 'mkdir -p docs && printf "# Notes\n" > docs/notes.md && "$ORD" save -m "add docs"'
)

"$ORD" workspace forget docs
ws_list_after="$("$ORD" workspace list)"
if [[ "$ws_list_after" == *"docs:"* ]]; then
    echo "error: expected docs workspace to be forgotten" >&2
    echo "$ws_list_after" >&2
    exit 1
fi

echo "==> 8. Recovery confirmation guards (ord agent rollback, ord undo --op, ord op restore)"
"$ORD" agent --name refactor-bot --scope "src/**" --allow-env ORD -m "checkpoint rollback smoke" -- \
    sh -eu -c '
        mkdir -p src
        printf "pub fn v1() {}\n" > src/recover.rs
        "$ORD" agent checkpoint before-refactor -m "tests passing before refactor"
        cp_list="$("$ORD" agent checkpoint list)"
        case "$cp_list" in
            *before-refactor*) ;;
            *) echo "error: expected before-refactor in ord agent checkpoint list: $cp_list" >&2; exit 1 ;;
        esac

        printf "pub fn broken() {}\n" > src/recover.rs
        "$ORD" agent rollback before-refactor --dry-run >/dev/null

        set +e
        no_yes_out="$("$ORD" agent rollback before-refactor < /dev/null 2>&1)"
        no_yes_rc=$?
        json_no_yes_out="$("$ORD" agent rollback before-refactor --json 2>&1)"
        json_no_yes_rc=$?
        set -e
        if [ "$no_yes_rc" -eq 0 ] || [ "${no_yes_out#*refusing to apply without confirmation}" = "$no_yes_out" ]; then
            echo "error: expected ord agent rollback without --yes to fail with NeedsYes, rc=$no_yes_rc out=$no_yes_out" >&2
            exit 1
        fi
        if [ "$json_no_yes_rc" -eq 0 ] || [ "${json_no_yes_out#*confirmation_required}" = "$json_no_yes_out" ]; then
            echo "error: expected ord agent rollback --json without --yes to fail with confirmation_required, rc=$json_no_yes_rc out=$json_no_yes_out" >&2
            exit 1
        fi

        "$ORD" agent rollback before-refactor -y
        if ! grep -Fq "pub fn v1()" src/recover.rs; then
            echo "error: expected ord agent rollback before-refactor -y to restore v1" >&2
            exit 1
        fi

        "$ORD" agent rollback --to-start -y
        if [ -e src/recover.rs ]; then
            echo "error: expected ord agent rollback --to-start -y to remove src/recover.rs" >&2
            exit 1
        fi
    '

mkdir -p src
printf "pub fn op_v1() {}\n" > src/op_target.rs
"$ORD" save -m "op target v1"
printf "pub fn op_v2() {}\n" > src/op_target.rs
"$ORD" status >/dev/null
v2_snap_op_id="$("$ORD" op log -n 1 | awk 'NR == 1 { print $1 }')"
if [[ -z "$v2_snap_op_id" ]]; then
    echo "error: could not locate snapshot op ID in ord op log" >&2
    exit 1
fi

set +e
undo_no_yes_out="$("$ORD" undo --op "$v2_snap_op_id" < /dev/null 2>&1)"
undo_no_yes_rc=$?
undo_json_no_yes_out="$("$ORD" undo --op "$v2_snap_op_id" --json 2>&1)"
undo_json_no_yes_rc=$?
set -e
if [[ "$undo_no_yes_rc" -eq 0 || "$undo_no_yes_out" != *"refusing to apply without confirmation"* ]]; then
    echo "error: expected ord undo --op without --yes to fail with NeedsYes, rc=$undo_no_yes_rc out=$undo_no_yes_out" >&2
    exit 1
fi
if [[ "$undo_json_no_yes_rc" -eq 0 || "$undo_json_no_yes_out" != *"confirmation_required"* ]]; then
    echo "error: expected ord undo --op --json without --yes to fail with confirmation_required, rc=$undo_json_no_yes_rc out=$undo_json_no_yes_out" >&2
    exit 1
fi

"$ORD" undo --op "$v2_snap_op_id" --yes --json >/dev/null
if ! grep -Fq "pub fn op_v1()" src/op_target.rs; then
    echo "error: expected ord undo --op --yes to restore op_v1" >&2
    exit 1
fi

set +e
restore_no_yes_out="$("$ORD" op restore "$v2_snap_op_id" < /dev/null 2>&1)"
restore_no_yes_rc=$?
restore_json_no_yes_out="$("$ORD" op restore "$v2_snap_op_id" --json 2>&1)"
restore_json_no_yes_rc=$?
set -e
if [[ "$restore_no_yes_rc" -eq 0 || "$restore_no_yes_out" != *"refusing to apply without confirmation"* ]]; then
    echo "error: expected ord op restore without --yes to fail with NeedsYes, rc=$restore_no_yes_rc out=$restore_no_yes_out" >&2
    exit 1
fi
if [[ "$restore_json_no_yes_rc" -eq 0 || "$restore_json_no_yes_out" != *"confirmation_required"* ]]; then
    echo "error: expected ord op restore --json without --yes to fail with confirmation_required, rc=$restore_json_no_yes_rc out=$restore_json_no_yes_out" >&2
    exit 1
fi

"$ORD" op restore "$v2_snap_op_id" --yes --json >/dev/null
if ! grep -Fq "pub fn op_v2()" src/op_target.rs; then
    echo "error: expected ord op restore --yes to restore op_v2" >&2
    exit 1
fi

echo "Agent workflows doc smoke test passed."
