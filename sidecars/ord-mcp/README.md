# `ord-mcp` — Standalone MCP Stdio Sidecar for Ordinality

`ord-mcp` is an isolated, local-first Model Context Protocol (MCP) JSON-RPC 2.0 server over `stdio` that exposes core JSON-capable Ordinality (`ord`) workflows as typed tools over the documented `ordinality.cli.v1` JSON contract.

## Architecture & Guardrails

- **Standalone workspace**: `sidecars/ord-mcp/Cargo.toml` defines its own `[workspace]`, keeping the root `Cargo.toml`, root `Cargo.lock`, default `ord` binary, and verifier build graph unchanged.
- **Zero duplicated repository logic**: `ord-mcp` never reads `.ord/` directly. Every tool call and subscribed resource poll spawns `ord -C <repo> --lock-timeout <duration> --no-pager --json` with bounded pipes (32 MiB `stdout`, 4 MiB `stderr`) and `ORD_NON_INTERACTIVE=1`.
- **Clean stdio framing**: JSON-RPC 2.0 frames are written exclusively to `stdout`; diagnostic logs are written only to `stderr`.
- **Delegated agent runs**: Propagates `ORD_AGENT_RUN` and `ORD_AGENT_KEY` to spawned `ord` processes without ever logging `ORD_AGENT_KEY`.
- **MCP 2025-06-18 Roots, Subscriptions, and Progress**: Supports `roots/list` and `notifications/roots/list_changed` for global and multi-root IDE sessions, `resources/subscribe` / `resources/unsubscribe` with live `notifications/resources/updated`, and `_meta.progressToken` with `notifications/progress` frames.
- **Preemptive cancellation**: `notifications/cancelled` and `stdin` EOF immediately kill and reap in-flight child `ord` processes and cleanly join all background threads so no orphan process or stale repository lock remains.
- **Offline & local-first**: Supports stdio transport only; commands that reject `--json` are excluded from the tool catalog.

## Build & Run from Source

```bash
cargo build --manifest-path sidecars/ord-mcp/Cargo.toml
cargo run --manifest-path sidecars/ord-mcp/Cargo.toml -- \
  --repo /path/to/repo \
  --ord-bin /path/to/ord \
  --lock-timeout 5s
```

## CLI Subcommands & Options

Bare `ord-mcp` starts the stdio MCP server. Two helper subcommands simplify client onboarding and diagnostics:

- `ord-mcp setup <client>` — Configure `claude-code`, `codex`, `cursor`, `vscode`, `windsurf`, or `claude-desktop`.
  - `--scope <project|user>` — Target project-local or user-global config (defaults per client).
  - `--dry-run` — Preview unified config diff without writing.
  - `--print` — Print the standalone config snippet to stdout.
  - `--json` — Emit structured `ordinality.mcp.v1` JSON output with diff and snippet.
- `ord-mcp doctor` — Verify the `ord` binary, repository access via `ord status --no-snapshot --json`, and an in-process MCP handshake (supports `--json`, `--repo`, `--ord-bin`, `--lock-timeout`).

### Stdio Server Flags (bare `ord-mcp`)

| Flag | Default | Description |
| --- | --- | --- |
| `-C`, `--repo <PATH>` | MCP root or `.` | Explicit target Ordinality repository directory passed to `ord -C` (overrides MCP roots when specified) |
| `--ord-bin <PATH>` | `ORD_BIN` or `ord` | Path to the `ord` binary |
| `--lock-timeout <DURATION>` | `5s` | Lock timeout passed to `ord --lock-timeout` (overrides CLI's 30s default) |
| `--read-only` | `false` | Expose and allow only read-only tools (`readOnlyHint == true`) |
| `--local-only` | `false` | Expose and allow only local tools (`openWorldHint == false`) |
| `--toolset <PROFILE>` | `core` | Composable toolset profile filter (`core`, `inspect`, `mutate`, `agent`, `pr`, `full`); repeatable or comma-separated. Defaults to the 14-tool `core` profile; pass `--toolset full` to expose all registered tools or compose profiles (e.g. `--toolset core,inspect,mutate`). |
| `-V`, `--version` | — | Print version information and exit (supports `--json`) |

### Toolset Profiles, Rehearsal Parity & Dry-Run Previews

- **Default `core` profile (14 tools)**: When `--toolset` is omitted, `ord-mcp` exposes only the 14 `core` daily coding-agent tools (`ord_context`, `ord_status`, `ord_diff`, `ord_log`, `ord_show`, `ord_branch_list`, `ord_file_show`, `ord_file_list`, `ord_file_search`, `ord_save`, `ord_describe`, `ord_switch`, `ord_undo`, `ord_redo`). Pass `--toolset full` for all registered tools, or combine profiles such as `--toolset core,inspect,pr`. Policy-blocked tool calls return structured JSON-RPC recovery hints naming the blocking flags, the required `--toolset` profile, and any read-only MCP resource alternative (such as `ord://conflicts` or `ord://agent/policy`).
- **End-to-end merge rehearsal (`inspect` + `mutate`)**: `ord_rehearse_inventory`, `ord_rehearse_pairs`, `ord_rehearse_plan`, and `ord_rehearse_package` are registered under `inspect` (all local-only). `ord_rehearse_plan` and `ord_rehearse_pairs` accept `out` (to atomically save the `ordinality.cli.v1` JSON envelope outside `.ord/` for `from_rehearsal` in `ord_rehearse_package` or `ord_merge`) along with planning knobs (`overlay_cap_mib`, `group_size`, `orders`, `max_groups`).
- **Offline proof bundles (`inspect` + `mutate`)**: `ord_proof_show` and `ord_proof_verify` (local read-only, `inspect`) inspect and verify `.ocp` proof bundles offline with auto-repo discovery or explicit trust anchors, while `ord_proof_create` (local mutation, `mutate`) creates or exports `.ocp` proof bundles from the working copy, a saved `--revision`, or an agent `--run`. Both `ord_proof_verify` and `ord_proof_create` remain available under `--local-only`.
- **Full pull request lifecycle, review & stack sync (`pr`)**: All 18 `ord pr` subcommands are registered under `pr` — local offline `ord_pr_check`, open-world read-only inspection (`ord_pr_status`, `ord_pr_view`, `ord_pr_comments`, `ord_pr_checks`, `ord_pr_list`, `ord_pr_diff`), and open-world mutations with `dry_run: true` preview support (`ord_pr_create`, `ord_pr_review`, `ord_pr_reply`, `ord_pr_resolve_thread`, `ord_pr_sync`, `ord_pr_merge`, `ord_pr_ready`, `ord_pr_edit`, `ord_pr_close`, `ord_pr_reopen`, `ord_pr_checkout`). Open-world forge tools are automatically gated by `--local-only`, and all mutating PR tools are gated by `--read-only`.
- **Dry-run previews on destructive mutations (`mutate` + `pr`)**: `ord_branch_set`, `ord_branch_rename`, `ord_branch_delete`, `ord_workspace_remove`, and every mutating `ord_pr_*` tool accept `dry_run: true` to preview the exact planned change without mutating repository or forge state.

## Client Configuration

Run `ord-mcp setup <client>` for one-command setup, or preview first with `--dry-run`:

```bash
ord-mcp setup claude-code --dry-run
ord-mcp setup codex --dry-run
ord-mcp setup cursor --dry-run
ord-mcp setup vscode --dry-run
ord-mcp setup windsurf --dry-run
ord-mcp setup claude-desktop --dry-run
ord-mcp doctor
```

| Client | Default Scope | Config Path | Format |
| --- | --- | --- | --- |
| `claude-code` | `project` | `.mcp.json` (`--scope user`: `~/.claude.json`) | JSON (`mcpServers`) |
| `codex` | `user` | `~/.codex/config.toml` (`--scope project`: `.codex/config.toml`) | TOML (`[mcp_servers.ordinality]`) |
| `cursor` | `project` | `.cursor/mcp.json` (`--scope user`: `~/.cursor/mcp.json`) | JSON (`mcpServers`) |
| `vscode` | `project` | `.vscode/mcp.json` (`--scope user`: VS Code User `mcp.json`) | JSON (`servers`, `type: "stdio"`) |
| `windsurf` | `user` | `~/.codeium/windsurf/mcp_config.json` | JSON (`mcpServers`) |
| `claude-desktop` | `user` | OS Claude Desktop `claude_desktop_config.json` | JSON (`mcpServers`) |

See [`docs/guides/agent-workflows.md`](../../docs/guides/agent-workflows.md) for complete config snippets for all six clients, MCP roots resolution rules, resource subscriptions, and progress notifications.
