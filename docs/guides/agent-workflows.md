# Agent workflows and parallel workspaces guide

Ordinality tracks each coding-agent invocation as a signed run under an
ephemeral in-memory delegation key, checks every changed path against explicit
allow/deny globs before recording history or exporting to Git, and supports
multiple linked workspaces so parallel agents do not fight over one working
copy.

> **Early developer preview.** Ordinality is a local-first early developer
> preview with no server, no background daemon, and no multi-user landing
> service. File formats are drafts and not frozen, no FIPS-validated build is
> shipped and no CNSA 2.0 compliance claim is offered, no hardware-backed keys
> are provided, and Git author/committer identities remain unverified claims.

> **Native OS sandboxing by default.** In `workspace` (default) and `strict`
> modes, `ord agent` enforces native OS process, filesystem, environment, and
> network containment on Linux (Landlock, namespaces, or `bwrap`) and macOS
> (Seatbelt) before spawning the child process—without Docker or any background
> daemon; Windows AppContainer containment remains in preview. Writes are
> confined to the active (or `--isolated`) workspace root, `.ord`, an approved
> per-run temporary directory, and explicit `--allow-write` paths; the local
> device key store and concrete `--deny-path` locations are blocked from reads
> and writes; inherited host environment secrets are scrubbed by default; and
> outbound network access defaults to `off`. If the host OS cannot enforce the
> requested sandbox mode, `ord agent` fails closed instead of running
> unconfined. Pass `--sandbox off` to explicitly opt out (in `--sandbox off`,
> attribution and path scopes are cooperative only, and the child inherits the
> host environment and filesystem permissions). Note that the ephemeral
> run-scoped `ORD_AGENT_KEY` is still passed in the child's environment so
> in-run `ord save` commands can sign operations under the run's delegation.

---

## 1. Path-scoped guardrails

By default, `ord agent` delegates wildcard (`**`) path access for 8 hours under
the workload ID `local:agent`. Narrow every run with repeatable `--scope` and
`--deny-path` globs so out-of-scope edits are refused before authoritative
history or Git moves.

### Shipped `ord agent` flags

- `--profile <name>`: activate a named guardrail profile from user-global or
  repository-local preferences (`agent.profile.<name>.*`).
- `--name <name>`: workload ID `local:<name>` (1 to 64 printable ASCII bytes;
  defaults to configured preference or `agent`).
- `--hours <h>`: delegation lifetime from `1` to `168` hours (backward-compatible
  alias for `--ttl`; conflicts with `--ttl`; defaults to configured preference
  or `8`).
- `--ttl <duration>`: delegation lifetime supporting `s`, `m`, and `h` units
  from `1s` to `168h` (conflicts with `--hours`; defaults to configured
  preference or `8h`).
- `--timeout <duration>`: maximum wall-clock runtime for the child command,
  supporting `s`, `m`, and `h` units (for example `30s`, `15m`, `2h`).
- `--on-scope-violation <mode>`: action when the run ends with out-of-scope
  edits (`revert`, `keep`, or `prompt`; defaults to configured preference or
  `revert`). In `prompt` mode on an interactive terminal, `ord agent` prompts
  to approve under the local device key, revert, or keep on disk (falling back
  to `revert` when non-interactive).
- `--scope <glob>`: allowed repository-relative path glob (repeatable; defaults
  to configured preference or `**`).
- `--deny-path <glob>`: denied repository-relative path glob that overrides
  `--scope` (repeatable; merged additively with configured deny paths).
- `--max-files <n>`: maximum number of changed files allowed in the run
  (positive integer; defaults to configured preference or unbounded).
- `--max-lines <n>`: maximum total added plus deleted lines allowed across
  regular files in the run (positive integer; defaults to configured
  preference or unbounded).
- `--max-bytes <n>`: maximum total diff byte size allowed in the run (positive
  integer; defaults to configured preference or unbounded).
- `-m <text>` / `--message <text>`: optional task label recorded on the run.
- `--no-default-deny`: clear inherited preference and profile deny paths for
  this run only (explicit `--deny-path` flags on the command line still apply).
- `--allow-expired-exit`: preserve the child process exit status even if the
  delegation expires before the run closes.
- `--isolated`: provision and run inside an isolated ephemeral secondary
  workspace under `.ord/agent-workspaces/<name>` (and a linked Git worktree
  when colocated), leaving the caller's working copy untouched.
- `--workspace <name>`: explicit name for the isolated workspace provisioned
  by `--isolated` (requires `--isolated`; defaults to `agent-<run_prefix>`).
- `--base <rev>`: base revision for the isolated workspace provisioned by
  `--isolated` (requires `--isolated`; defaults to `@-`, or the initial root).
- `--sandbox <strict|workspace|off>`: native OS containment mode (defaults to
  configured preference or `workspace`). `workspace` allows read-only host
  system access while confining writes to the workspace, `.ord`, and a per-run
  temp directory and blocking the local device key store and concrete
  `--deny-path` targets; `strict` tightens host read access; `off` explicitly
  opts out to unconfined execution.
- `--network <off|allowlist|host>`: outbound network policy for sandboxed runs
  (defaults to configured preference or `off`). `off` disables outbound network
  access; `allowlist` routes outbound HTTP/HTTPS through a local allowlist
  proxy limited to `--allow-host` / `agent.network_allowlist`; `host` allows
  unrestricted host networking.
- `--allow-host <host[:port]>`: allowlisted outbound host for `--network
  allowlist` (repeatable).
- `--allow-read <path>`: additional host filesystem path permitted for read
  access inside the sandbox (repeatable).
- `--allow-write <path>`: additional host filesystem path permitted for write
  access inside the sandbox (repeatable).
- `--allow-env <var>`: additional host environment variable name permitted in
  the scrubbed child environment (repeatable).
- `--run-id-file <path>`: write the 32-character lowercase hex run ID (followed
  by a newline) to `<path>` immediately after `RUN_START` succeeds and before
  spawning the child command.

### Native OS sandboxing and platform requirements

`ord agent` probes the host OS before mutating repository state or spawning the
child command, records the active sandbox mode, backend name, and network
policy in local run metadata (`ord agent show` and `ord agent list`), and fails
closed with a remediation hint if containment cannot be enforced:

- **Linux:** Uses unprivileged user, mount, and network namespaces combined
  with Landlock LSM when the kernel supports Landlock (`linux-landlock-userns`
  or `linux-mount-userns`), or falls back to `bwrap` (`bubblewrap`,
  `linux-bwrap`) when direct user namespaces are restricted. Requires either
  unprivileged user namespaces (`kernel.unprivileged_userns_clone=1` and
  AppArmor userns permission) or `bwrap` on `PATH`.
- **macOS:** Uses native Seatbelt (`sandbox-exec`, `macos-seatbelt`) with a
  generated per-run profile confining writes, blocking the device key store and
  concrete `--deny-path` targets, and controlling outbound network access.
- **Windows (preview):** Windows AppContainer containment remains in preview;
  it uses AppContainer isolation paired with a Windows Job Object
  (`windows-appcontainer`) that terminates the entire process tree on
  `--timeout` or delegation expiry.
- **Explicit opt-out (`--sandbox off`):** Disables OS sandboxing and
  environment scrubbing for environments where host sandboxing is unavailable
  or intentionally bypassed. Post-hoc `ord save` / run-close scope enforcement
  still runs as defense in depth.

### Accepted vs. refused edits

The following session allows edits under `src/**`, explicitly denies
`src/secrets/**`, accepts a change to `src/lib.rs`, and refuses an edit to
`src/secrets/key.txt` with exit code `1`:

```console
$ ord agent --name coder --scope "src/**" --deny-path "src/secrets/**" -m "add helper" -- \
    sh -c 'mkdir -p src && printf "fn add(a: i32, b: i32) -> i32 { a + b }\n" > src/lib.rs && ord save -m "add helper"'
saved xqxyoqxz (1 added, 0 modified, 0 deleted): add helper

$ ord agent --name coder --scope "src/**" --deny-path "src/secrets/**" -- \
    sh -c 'mkdir -p src/secrets && printf "top-secret\n" > src/secrets/key.txt && ord save -m "leak secret"'; echo "exit=$?"
ord: path(s) out of delegation scope: src/secrets/key.txt (allowed: src/**; denied: src/secrets/**)
hint: ord agent will automatically revert rejected path(s) on disk when this run closes; pass '--on-scope-violation keep' to preserve them for inspection
ord: automatically reverted out-of-scope path(s): src/secrets/key.txt
exit=1
```

Because `ord save` refused the edit before snapshotting or exporting, the
authoritative Ordinality history and colocated Git `HEAD` do not move, and
`ord agent` automatically reverts `src/secrets/key.txt` on disk when closing
the run (pass `--on-scope-violation keep` if you want to leave rejected files
on disk and clean them up manually with `ord restore`).

### Inspecting runs with `ord agent show`

List recorded runs and inspect a run's scope, deny rules, changed files, and
signed operation timeline:

```console
$ ord agent list
2c87e580  failed(1)  2026-12-26T15:49:53Z  2026-12-26T15:49:53Z  0s       2 ops  local:coder  sh -c 'mkdir -p src/secrets && ...
f7a21458  ended      2026-12-26T15:49:53Z  2026-12-26T15:49:53Z  0s       5 ops  local:coder  sh -c 'mkdir -p src && ...

$ ord agent show f7a21458
run:        f7a2145894f13b81d18e8ab9a4331381
workload:   local:coder
status:     ended
command:    sh -c 'mkdir -p src && printf "fn add(a: i32, b: i32) -> i32 { a + b }\\n" > src/lib.rs && "$ORD" save -m "add helper"'
exit_code:  0
scope:      src/**
deny:       src/secrets/**
started:    2026-12-26T15:49:53Z  cbb6d3e04c36
ended:      2026-12-26T15:49:53Z  d43ef72c952b
duration:   0s
operations: 5
changed (1):
  A  src/lib.rs  (+1/-0)
timeline (5):
  2026-12-26T15:49:53Z  cbb6d3e04c36  run start
  2026-12-26T15:49:53Z  63f79cd60d12  snapshot    d5cdc83bd2ef
  2026-12-26T15:49:53Z  849bb81b2f37  save        df28025632ae  add helper
  2026-12-26T15:49:53Z  dba7c96a51f6  git export
  2026-12-26T15:49:53Z  d43ef72c952b  run end
```

You can also pass `--stat` or `--patch` to `ord agent show`, inspect diffs with
`ord agent diff <run-prefix>`, interactively review and keep selected hunks
(optionally promoting them straight into a Device-signed saved revision), or
roll back an entire run in one command:

```console
$ ord agent review f7a21458 --save -m "feat: add helper"
$ ord agent review f7a21458 --dry-run
$ ord undo --run f7a21458 --yes
```

`ord agent review <run-prefix>` accepts optional `<path>...` filters,
`--exclude <path>` (repeatable), `--save`, `-m`/`--message <text>` (implies
`--save`), and `-n`/`--dry-run` (also usable with `--json`). Rejected hunks are
reverted via a Device-signed `UNDO_RUN` operation (using 3-way merge or
first-class conflicts if later human edits touched the same paths) while
keeping all original `Agent_Key` run operations intact for `ord verify` and
`ord provenance`.

---

## 2. Reusable guardrail profiles

Instead of repeating `--scope` and `--deny-path` on every invocation, store
reusable defaults and named profiles with `ord config set`.

### Preference keys and resolution order

- **Base defaults:** `agent.default_name`, `agent.default_hours`,
  `agent.default_ttl`, `agent.default_timeout`, `agent.on_scope_violation`,
  `agent.remote_actions`, `agent.default_scope`, `agent.deny_paths`,
  `agent.default_max_files`, `agent.default_max_lines`,
  `agent.default_max_bytes`, `agent.sandbox`, `agent.network`,
  `agent.network_allowlist`, `agent.allow_read`, `agent.allow_write`, and
  `agent.allow_env`.
- **Named profiles:** `agent.profile.<name>.name`,
  `agent.profile.<name>.hours`, `agent.profile.<name>.ttl`,
  `agent.profile.<name>.timeout`, `agent.profile.<name>.on_scope_violation`,
  `agent.profile.<name>.remote_actions`, `agent.profile.<name>.scope`,
  `agent.profile.<name>.deny_paths`, `agent.profile.<name>.max_files`,
  `agent.profile.<name>.max_lines`, `agent.profile.<name>.max_bytes`,
  `agent.profile.<name>.sandbox`, `agent.profile.<name>.network`,
  `agent.profile.<name>.network_allowlist`, `agent.profile.<name>.allow_read`,
  `agent.profile.<name>.allow_write`, and `agent.profile.<name>.allow_env`.

Resolution precedence for `name`, `hours`/`ttl`, `timeout`,
`on_scope_violation`, `remote_actions`, `scope`, diff-size budgets
(`max_files`, `max_lines`, `max_bytes`), and sandbox/network controls
(`sandbox`, `network`, `network_allowlist`, `allow_read`, `allow_write`,
`allow_env`) is:

1. Built-in defaults (`name`: `agent`, `hours`/`ttl`: `8`/`8h`, `scope`: `**`,
   `on_scope_violation`: `revert`, `remote_actions`: `prompt`, `sandbox`:
   `workspace`, `network`: `off`, empty allowlists, unbounded budgets)
2. User-global preferences (`ord config set --global ...`)
3. Repository-local preferences (`ord config set ...`)
4. User-global named profile (`agent.profile.<name>.*`)
5. Repository-local named profile (`agent.profile.<name>.*`)
6. Explicit CLI flags (`--name`, `--hours`, `--ttl`, `--timeout`,
   `--on-scope-violation`, `--scope`, `--max-files`, `--max-lines`,
   `--max-bytes`, `--sandbox`, `--network`, `--allow-host`, `--allow-read`,
   `--allow-write`, `--allow-env`). `remote_actions` has no CLI flag override
   and is configured through preferences and profiles only.

Deny paths (`agent.deny_paths`, `agent.profile.<name>.deny_paths`, and
`--deny-path`) are **merged additively** across layers unless
`--no-default-deny` is passed on the CLI to clear inherited preference and
profile deny rules for that single run.

### Configuring and verifying a profile

Define a repository-local `backend` profile (comma-separated globs for list
keys):

```console
$ ord config set agent.profile.backend.name backend-bot
$ ord config set agent.profile.backend.hours 2
$ ord config set agent.profile.backend.scope "src/**,tests/**"
$ ord config set agent.profile.backend.deny_paths "src/secrets/**,.env*"
```

Preview the effective policy and source layer for each setting without mutating
the repository using `ord agent policy --profile <name>`:

```console
$ ord agent policy --profile backend
profile:    backend
name:       backend-bot  (profile:backend (local))
hours:      2  (profile:backend (local))
scope:      src/**, tests/**  (profile:backend (local))
deny:       src/secrets/** (profile:backend (local)), .env* (profile:backend (local))
```

Then run an agent with that profile active:

```console
$ ord agent --profile backend -m "update API tests" -- ./run-backend-agent.sh
```

### Checkpointing and rolling back inside a run

Inside an active `ord agent` session, an agent can save named local checkpoints
without creating permanent DAG revisions, and roll back cleanly if a step fails:

```console
$ ord agent checkpoint before-refactor -m "tests passing before refactor"
$ ord agent checkpoint list
$ ord agent checkpoint show before-refactor --stat
$ ord agent checkpoint diff before-refactor --stat
$ ord agent checkpoint diff before-refactor after-refactor -- src/
$ ord agent rollback before-refactor --dry-run
$ ord agent rollback before-refactor -y
$ ord agent rollback --to-start -y
```

Because `ord agent rollback` mutates the working copy, it prints a tree preview
and prompts `[y/N/d/s]` (`y`/`yes` to apply, `N` to cancel, `d`/`diff` for a
unified patch, `s`/`stat` for a diffstat; `--stat` and `-p`/`--patch` also print
those upfront) on interactive human terminals. Inside non-interactive shells,
active agent runs, or `--json` mode, omitting `-y`/`--yes` fails closed with
`NeedsYes` (`confirmation_required`), so automated sessions must pass `-y` or
`--yes`.

Supervisors can also inspect checkpoints read-only via `ord agent show <run>`,
`ord agent checkpoint list --run <run>`, `ord agent checkpoint show <name>
--run <run> --stat --patch`, or `ord agent checkpoint diff <from> [<to>] --run
<run> [--stat] [-- <path>...]`, and restore a checkpoint interactively with
`ord agent rollback <name> --run <run>` (or pass `-y`/`--yes` in scripts and
`--json` mode). Inside an active agent run, `ord undo` and `ord undo --op` stop
at the run's `run start` boundary so pre-run human operations cannot be undone
by an agent.

To clear inherited deny rules for a single exceptional run while keeping an
explicit CLI deny rule, combine `--profile`, `--no-default-deny`, and
`--deny-path`:

```console
$ ord agent --profile backend --no-default-deny --deny-path "src/secrets/**" -- ./run-migration.sh
```

### Comparing competing runs and promoting a winner

When running parallel or repeated agent attempts on the same task, compare two
or more runs side by side without modifying `.ord/` or the working copy, then
promote the winning attempt (with an optional Device-signed `SAVE` revision):

```console
$ ord agent compare <run-a> <run-b>
$ ord agent compare <run-a> <run-b> --stat --patch --path src/
$ ord agent compare <run-a> <run-b> --json
$ ord agent promote <run-a> --dry-run
$ ord agent promote <run-a> --save -m "Adopt winning fix" --discard <run-b>
```

`ord agent compare` resolves each run's actual workspace working-copy tree
(including runs executed in linked secondary workspaces), reports base-view
alignment, separates shared paths from per-run unique paths, and emits
deterministic `ordinality.cli.v1` JSON when `--json` is passed. `ord agent promote`
refuses active or dead runs, keeps all losing runs intact in the signed
operation log (recording `--discard` only in local `.ord/runs/<run_id>/metadata`),
automatically removes ephemeral workspaces created by `ord agent --isolated`
for the promoted and `--discard` runs (unless `--keep-workspaces` is passed),
and never deletes user-managed workspaces created with `ord workspace add`.

When the target workspace still matches the winning run's start `base_tree`,
`ord agent promote` applies the winning tree directly via a forward
Device-signed `OP_RESTORE`. When the target workspace has drifted since the run
started (`current_tree` differs from `base_tree`), `ord agent promote` runs a
deterministic 3-way tree merge by default: non-overlapping workspace edits are
preserved, and overlapping edits are recorded as first-class `pqvcs/conflict/v1`
entries that you can inspect and resolve with `ord resolve` (for example,
`ord resolve --list` followed by `ord resolve`). If `--save` (or `-m`/`--message`)
is supplied and the 3-way merge produces unresolved conflicts, `ord agent promote`
refuses `--save` and leaves the working copy and history unchanged; re-run
without `--save`, resolve the conflicts with `ord resolve`, and then run
`ord save`. Pass `-f`/`--force` only when you want to bypass the 3-way drift
merge and overwrite the drifted workspace with the winning run snapshot verbatim
(in addition to overriding the active Git-operation guard).

---

## 3. Parallel runs with linked workspaces

A single working copy can only hold one set of edits at a time. To run multiple
coding agents in parallel against the same repository without lock contention
or mixed attribution, either pass `--isolated` directly to `ord agent` or
create persistent linked workspaces with `ord workspace`.

Each workspace keeps its own working-copy lock and state (`wc-state`,
`wc-rev`, `checkout-pending`) while sharing the primary repository's object
store (`.ord/objects`), signed operation log (`.ord/oplog`), signers, and run
records. In a colocated Git repository, both `ord agent --isolated` and
`ord workspace add` also create or attach a linked Git worktree.

### Single-flag isolated runs

For one-off or competing agent attempts, pass `--isolated` to provision a
managed ephemeral workspace under `.ord/agent-workspaces/<name>`, execute the
agent inside it, and leave your primary working copy untouched:

```console
$ ord agent --isolated --name attempt-a -- ./run-agent-a.sh
$ ord agent --isolated --workspace exp-b --base @- --name attempt-b -- ./run-agent-b.sh
$ ord agent compare <run-a> <run-b>
$ ord agent promote <run-a> --save -m "Adopt winning fix" --discard <run-b>
```

When `ord agent promote` succeeds, it automatically removes the ephemeral
workspaces belonging to the promoted run and any `--discard` runs (pass
`--keep-workspaces` to retain them, or `--dry-run` to preview what will be
removed). Manually created `ord workspace add` workspaces are never removed
automatically.

### Creating and listing persistent workspaces

```console
$ ord workspace add ../agent-docs --name docs
added workspace docs at /tmp/repo/../agent-docs (tukrrnvz 4557d5d2c8cc)

$ ord workspace list
* default: xkqpqxys da7efb68155a (no description)
  docs: tukrrnvz 4557d5d2c8cc (no description)
```

Pass `-r <revision>` / `--revision <revision>` to base the new workspace on a
specific revision instead of the default (`@-`, or the initial root).

### Running two scoped agents concurrently

With two workspaces and two profiles (or explicit `--scope` flags), run both
agents at the same time in separate terminals or background shells:

```console
# Terminal 1 (primary workspace: backend scope)
$ ord agent --profile backend -m "implement endpoint" -- ./run-backend-agent.sh

# Terminal 2 (linked workspace: docs scope)
$ (cd ../agent-docs && ord agent --name docs-bot --scope "docs/**" -m "update docs" -- ./run-docs-agent.sh)
```

Each run receives its own `Run_ID`, ephemeral delegation key, path scope, and
signed operations in the shared operation log.

### Refreshing stale workspaces and cleaning up

If another workspace rewrites or moves the revision that your current workspace
points to, Ordinality refuses mutations until you refresh the working copy:

```console
$ ord workspace update-stale
```

When a secondary workspace is no longer needed, detach it from the repository
view without deleting files on disk (the primary `default` workspace cannot be
forgotten):

```console
$ ord workspace forget docs
forgot workspace docs
```

---

## 4. Wrapping coding tools

The examples below are **shell invocation patterns**, not built-in tool
integrations or plugins. Because `ord agent` wraps any command after `--`, you
can launch third-party coding CLIs directly inside a scoped delegation and save
their edits with `ord save`.

### Claude Code

```console
$ ord agent --profile backend -m "fix parser edge case" -- \
    sh -c 'claude -p "Fix the trailing-comma bug in src/parser.rs and add a unit test" && ord save -m "fix parser edge case"'
```

### Codex

```console
$ ord agent --profile backend -m "add retry backoff" -- \
    sh -c 'codex exec "Add exponential backoff in src/client.rs" && ord save -m "add retry backoff"'
```

### Aider

```console
$ ord agent --name docs-bot --scope "docs/**" --deny-path "docs/internal/**" -m "refresh CLI examples" -- \
    sh -c 'aider --yes --message "Update examples in docs/guides/" && ord save -m "refresh CLI examples"'
```

### Reviewing and rolling back wrapped runs

After any wrapped tool exits, inspect what it touched and roll back the entire
run in one command if the result is unsatisfactory:

```console
$ ord agent list -n 5
$ ord agent show <run-prefix> --stat
$ ord undo --run <run-prefix> --yes
```

---

## 5. Connecting MCP clients (`ord-mcp` stdio sidecar)

If your coding client supports the Model Context Protocol (MCP), install and run
the standalone `ord-mcp` stdio sidecar (`sidecars/ord-mcp/`) instead of wrapping
raw shell commands. `ord-mcp` invokes `ord -C <repo> --lock-timeout <duration>
--no-pager --json` over the `ordinality.cli.v1` contract, exposes typed JSON
Schemas with MCP safety annotations (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`), provides read-only MCP resources
(`ord://context`, `ord://status`, `ord://branches`, `ord://conflicts`,
`ord://agent/policy`, `ord://log/recent`) and guided workflow prompts
(`resolve_conflicts`, `review_agent_run`, `check_pr_readiness`), and propagates
`ORD_AGENT_RUN`, `ORD_AGENT_KEY`, and `ORD_NON_INTERACTIVE=1` to child `ord`
processes.

### Installing `ord-mcp`

Prebuilt binaries are published alongside `ord` for Linux, macOS, and Windows:

- **Homebrew (macOS and Linux, numbered stable releases only)** — `ord-mcp` is
  installed automatically with the `ordinality` formula on numbered stable
  releases published by `.github/workflows/release.yml` (`Ordinality-Labs/tap`
  is not populated for `v0.1.0-preview.N` prereleases; preview users should use
  the installer scripts or GitHub Release archives below):

  ```console
  $ brew install Ordinality-Labs/tap/ordinality
  ```

- **Shell installer (Linux and macOS)**:

  ```console
  $ ./scripts/install-ord.sh --with-mcp
  ```

- **PowerShell installer (Windows)**:

  ```powershell
  pwsh scripts/install-ord.ps1 -WithMcp
  ```

- **GitHub Releases**: download the matching `ord-mcp-<tag>-<target>.tar.gz` or
  `.zip` archive and verify its checksum against `SHA256SUMS`.

Verify the installed binary:

```console
$ ord-mcp --version --json
```

If you prefer to build the sidecar from source:

```console
$ cargo build --release --manifest-path sidecars/ord-mcp/Cargo.toml
```

### Capability gates and workspace-scoped resources

Restrict the MCP tool surface exposed to a client by passing capability gate
flags when launching `ord-mcp`:

- `--read-only`: expose and allow only read-only tools (`readOnlyHint == true`).
- `--local-only`: expose and allow only local tools (`openWorldHint == false`).
- `--toolset <profile>`: expose and allow only tools belonging to the selected
  composable toolset profile (`core`, `inspect`, `mutate`, `agent`, `pr`, or
  `full`; repeatable or comma-separated; defaults to the 14-tool `core`
  profile). Pass `--toolset full` to expose all registered tools, or compose
  profiles such as `--toolset core,inspect,pr`. Policy-blocked tool calls return
  structured JSON-RPC recovery hints naming the blocking flags, the enabling
  `--toolset` profile, and any read-only MCP resource alternative.
- **Agent supervision & checkpoint inspection (`--toolset agent`)**: Exposes
  all 12 delegated-agent tools over MCP without shelling out — read-only
  inspection tools (`ord_agent_list`, `ord_agent_show`, `ord_agent_policy`,
  `ord_agent_checkpoint_list`, `ord_agent_checkpoint_show`,
  `ord_agent_checkpoint_diff`, `ord_agent_diff`, `ord_agent_compare`, all
  available under `--read-only`) and mutating lifecycle tools
  (`ord_agent_checkpoint`, `ord_agent_rollback`, `ord_agent_promote`,
  `ord_agent_close`). For example, to inspect or compare checkpoints read-only
  before rolling back, call `ord_agent_checkpoint_show` with
  `{"name": "before-refactor", "run": "<run-prefix>", "stat": true, "patch": true}`
  or `ord_agent_checkpoint_diff` with
  `{"from": "before-refactor", "to": "after-refactor", "run": "<run-prefix>", "stat": true, "paths": ["src/"]}`.
- **Rehearsal & dry-run parity**: Under `--toolset inspect`, `ord_rehearse_inventory`,
  `ord_rehearse_pairs`, `ord_rehearse_plan` (with `out` and planning knobs
  `overlay_cap_mib`, `group_size`, `orders`, `max_groups`), and
  `ord_rehearse_package` run end-to-end local rehearsals without shell
  redirection. Destructive branch and workspace mutations (`ord_branch_set`,
  `ord_branch_rename`, `ord_branch_delete`, `ord_workspace_remove`) support
  `dry_run: true` to preview planned changes under a read lock.

In addition to the default repository resources (`ord://context`, `ord://status`,
`ord://branches`, `ord://conflicts`, `ord://agent/policy`, `ord://log/recent`),
`ord-mcp` exposes six workspace-scoped MCP resource templates for named
registered workspaces:

- `ord://workspace/{workspace}/context`
- `ord://workspace/{workspace}/status`
- `ord://workspace/{workspace}/branches`
- `ord://workspace/{workspace}/conflicts`
- `ord://workspace/{workspace}/agent/policy`
- `ord://workspace/{workspace}/log/recent`

### One-command client setup and diagnostics

Use `ord-mcp setup <client>` to generate, preview, or merge MCP configuration
for Claude Code, Codex, Cursor, VS Code, Windsurf, or Claude Desktop without
hand-editing JSON or TOML syntax:

```console
$ ord-mcp setup claude-code --dry-run --json
$ ord-mcp setup cursor
$ ord-mcp setup vscode --scope project
$ ord-mcp setup codex --scope user
$ ord-mcp setup windsurf --print
$ ord-mcp setup claude-desktop --dry-run
```

Useful `ord-mcp setup` options:

- `--scope <project|user>`: select project-local or user-global configuration
  (defaults to `project` for `claude-code`, `cursor`, and `vscode`, and `user`
  for `codex`, `windsurf`, and `claude-desktop`).
- `--dry-run`: preview the unified config diff without writing to disk.
- `--print`: print the standalone configuration snippet to stdout.
- `--json`: emit a machine-readable `ordinality.mcp.v1` JSON envelope
  including the config path, snippet, and unified diff.
- `--repo <path>`, `--ord-bin <path>`, `--lock-timeout <duration>`,
  `--read-only`, `--local-only`, `--toolset <profile>`: embed optional server
  flags into the generated client entry. Omit `--repo` for global or multi-root
  IDE installs so `ord-mcp` resolves repositories dynamically from MCP roots.

Verify your `ord` binary, repository access, and MCP handshake at any time with:

```console
$ ord-mcp doctor
$ ord-mcp doctor --json
```

### MCP roots, resource subscriptions, and live progress

`ord-mcp` implements the MCP `2025-06-18` Roots, Resources subscription, and
Progress protocols while delegating all repository access to `ord --json`:

- **Dynamic repository roots**: When a client advertises `capabilities.roots`,
  `ord-mcp` queries `roots/list` after `notifications/initialized` and refreshes
  cached roots on `notifications/roots/list_changed`. Target repositories
  resolve per call in order of explicit `--repo` flag, explicit per-call `root`
  argument (`file://` URI), single discovered MCP root, and current working
  directory fallback. Multi-root sessions that omit `root` receive a structured
  error listing all discovered root URIs.
- **Resource subscriptions**: `ord-mcp` advertises `resources.subscribe: true`,
  handles `resources/subscribe` and `resources/unsubscribe`, and emits
  `notifications/resources/updated` immediately after mutating tool calls
  succeed as well as on external repository changes via bounded background
  polling of `ord --json`.
- **Progress notifications**: Passing `_meta.progressToken` on `tools/call`
  (for example on `ord_verify`, `ord_bisect_run`, `ord_fetch`, `ord_pull`,
  `ord_push`, or `ord_rehearse_plan`) streams `notifications/progress` frames
  on start, incremental stderr updates or heartbeats, and completion.

### Claude Code

Run `ord-mcp setup claude-code` to update `.mcp.json` (or `--scope user` for
`~/.claude.json`), or add the snippet manually:

```json
{
  "mcpServers": {
    "ordinality": {
      "command": "ord-mcp",
      "args": []
    }
  }
}
```

Or add it from the CLI:

```console
$ claude mcp add --transport stdio ordinality -- \
    ord-mcp --repo . --ord-bin ord --lock-timeout 5s
```

### Codex

Run `ord-mcp setup codex` to update `~/.codex/config.toml` (or `--scope project`
for `.codex/config.toml`), or add an `[mcp_servers.ordinality]` entry manually:

```toml
[mcp_servers.ordinality]
command = "ord-mcp"
args = []
```

### Cursor

Run `ord-mcp setup cursor` to update `.cursor/mcp.json` (or `--scope user` for
`~/.cursor/mcp.json`), or add the snippet manually:

```json
{
  "mcpServers": {
    "ordinality": {
      "command": "ord-mcp",
      "args": []
    }
  }
}
```

### VS Code

Run `ord-mcp setup vscode` to update `.vscode/mcp.json` (or `--scope user` for
your user VS Code `mcp.json`), or add the snippet manually:

```json
{
  "servers": {
    "ordinality": {
      "type": "stdio",
      "command": "ord-mcp",
      "args": []
    }
  }
}
```

### Windsurf

Run `ord-mcp setup windsurf` to update `~/.codeium/windsurf/mcp_config.json`,
or add the snippet manually:

```json
{
  "mcpServers": {
    "ordinality": {
      "command": "ord-mcp",
      "args": []
    }
  }
}
```

### Claude Desktop

Run `ord-mcp setup claude-desktop` to update `claude_desktop_config.json`, or
add the snippet manually:

```json
{
  "mcpServers": {
    "ordinality": {
      "command": "ord-mcp",
      "args": []
    }
  }
}
```

When launching Claude Code, Codex, or another MCP client inside
`ord agent ... -- <client>`, `ord-mcp` inherits `ORD_AGENT_RUN` and
`ORD_AGENT_KEY` from the environment so `ord_save` and other write tools sign
under the active delegated run without interactive prompts.

For full low-level command syntax and lock/recovery details, see the
[Local CLI user guide](../m2/README.md) (`ord agent` and `ord workspace`
sections).
