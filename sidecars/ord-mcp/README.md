# `ord-mcp` — Standalone MCP Stdio Sidecar for Ordinality

`ord-mcp` is an isolated, local-first Model Context Protocol (MCP) JSON-RPC 2.0 server over `stdio` that exposes core JSON-capable Ordinality (`ord`) workflows as typed tools over the documented `ordinality.cli.v1` JSON contract.

## Architecture & Guardrails

- **Standalone workspace**: `sidecars/ord-mcp/Cargo.toml` defines its own `[workspace]`, keeping the root `Cargo.toml`, root `Cargo.lock`, default `ord` binary, and verifier build graph unchanged.
- **Zero duplicated repository logic**: `ord-mcp` never reads `.ord/` directly. Every tool call spawns `ord -C <repo> --lock-timeout <duration> --no-pager --json` with bounded pipes (32 MiB `stdout`, 4 MiB `stderr`) and `ORD_NON_INTERACTIVE=1`.
- **Clean stdio framing**: JSON-RPC 2.0 frames are written exclusively to `stdout`; diagnostic logs are written only to `stderr`.
- **Delegated agent runs**: Propagates `ORD_AGENT_RUN` and `ORD_AGENT_KEY` to spawned `ord` processes without ever logging `ORD_AGENT_KEY`.
- **Preemptive cancellation**: `notifications/cancelled` and `stdin` EOF immediately kill and reap in-flight child `ord` processes so no orphan process or stale repository lock remains.
- **Offline & local-first**: Supports stdio transport only; commands that reject `--json` are excluded from the tool catalog.

## Build & Run from Source

```bash
cargo build --manifest-path sidecars/ord-mcp/Cargo.toml
cargo run --manifest-path sidecars/ord-mcp/Cargo.toml -- \
  --repo /path/to/repo \
  --ord-bin /path/to/ord \
  --lock-timeout 5s
```

## CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `-C`, `--repo <PATH>` | `.` | Target Ordinality repository directory passed to `ord -C` |
| `--ord-bin <PATH>` | `ORD_BIN` or `ord` | Path to the `ord` binary |
| `--lock-timeout <DURATION>` | `5s` | Lock timeout passed to `ord --lock-timeout` (overrides CLI's 30s default) |
| `--read-only` | `false` | Expose and allow only read-only tools (`readOnlyHint == true`) |
| `--local-only` | `false` | Expose and allow only local tools (`openWorldHint == false`) |
| `--toolset <PROFILE>` | `full` | Composable toolset profile filter (`core`, `inspect`, `mutate`, `agent`, `pr`, `full`); repeatable or comma-separated |
| `-V`, `--version` | — | Print version information and exit (supports `--json`) |

## Client Configuration

See [`docs/guides/agent-workflows.md`](../../docs/guides/agent-workflows.md) for Claude Code and Codex MCP configuration examples.
