//! Entry point for `ord-mcp`, a standalone MCP stdio server over `ord --json`
//! with one-command client `setup` and `doctor` subcommands.

use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use serde::Serialize;

use ord_mcp::client::OrdClient;
use ord_mcp::doctor::{format_doctor_report, run_doctor_checks, DoctorArgs};
use ord_mcp::server::{CapabilityPolicy, McpServer};
use ord_mcp::setup::{run_setup, SetupArgs, MCP_CLI_SCHEMA};
use ord_mcp::toolsets::{Toolset, ToolsetMask};

#[derive(Serialize)]
struct VersionData {
    product: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct VersionEnvelope {
    schema: &'static str,
    command: &'static str,
    ok: bool,
    data: VersionData,
}

/// Optional CLI subcommands; bare `ord-mcp` runs the stdio MCP server.
#[derive(Debug, Subcommand)]
enum Command {
    /// Configure an MCP client (Claude Code, Codex, Cursor, VS Code, Windsurf, or Claude Desktop).
    Setup(SetupArgs),
    /// Verify `ord` binary availability, repository access, and MCP handshake.
    Doctor(DoctorArgs),
}

/// Standalone MCP stdio sidecar for Ordinality over the `ordinality.cli.v1` JSON contract.
#[derive(Debug, Parser)]
#[command(name = "ord-mcp", about, disable_version_flag = true)]
struct Args {
    /// Optional subcommand (`setup` or `doctor`). Omit to start the stdio MCP server.
    #[command(subcommand)]
    command: Option<Command>,
    /// Target Ordinality repository directory (overrides MCP roots; defaults to current directory).
    #[arg(short = 'C', long = "repo")]
    repo: Option<PathBuf>,
    /// Path to the `ord` binary (defaults to `ORD_BIN` env var or `ord` on PATH).
    #[arg(long = "ord-bin")]
    ord_bin: Option<PathBuf>,
    /// Repository lock timeout passed to `ord --lock-timeout`.
    #[arg(long = "lock-timeout", default_value = "5s")]
    lock_timeout: String,
    /// Print version information and exit.
    #[arg(short = 'V', long = "version")]
    version: bool,
    /// Emit minified JSON output (supported with `--version`).
    #[arg(long = "json")]
    json: bool,
    /// Expose and allow only read-only tools (`readOnlyHint == true`).
    #[arg(long = "read-only")]
    read_only: bool,
    /// Expose and allow only local tools (`openWorldHint == false`).
    #[arg(long = "local-only")]
    local_only: bool,
    /// Composable toolset profiles to expose (repeatable or comma-separated; defaults to `full`).
    #[arg(long = "toolset", value_enum, value_delimiter = ',')]
    toolsets: Vec<Toolset>,
}

fn env_duration_ms(var: &str) -> Option<Duration> {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_millis)
}

fn main() -> ExitCode {
    let args = Args::parse();

    if let Some(subcommand) = args.command {
        return match subcommand {
            Command::Setup(setup_args) => match run_setup(&setup_args) {
                Ok(output) => {
                    print!("{output}");
                    if !output.ends_with('\n') {
                        println!();
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("ord-mcp setup: {err}");
                    ExitCode::FAILURE
                }
            },
            Command::Doctor(doctor_args) => {
                let report = run_doctor_checks(&doctor_args);
                match format_doctor_report(&report, doctor_args.json) {
                    Ok(output) => {
                        print!("{output}");
                        if !output.ends_with('\n') {
                            println!();
                        }
                        if report.ok {
                            ExitCode::SUCCESS
                        } else {
                            ExitCode::FAILURE
                        }
                    }
                    Err(err) => {
                        eprintln!("ord-mcp doctor: {err}");
                        ExitCode::FAILURE
                    }
                }
            }
        };
    }

    if args.version {
        if args.json {
            let envelope = VersionEnvelope {
                schema: MCP_CLI_SCHEMA,
                command: "version",
                ok: true,
                data: VersionData {
                    product: "ord-mcp",
                    version: env!("CARGO_PKG_VERSION"),
                },
            };
            match serde_json::to_string(&envelope) {
                Ok(line) => {
                    println!("{line}");
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    eprintln!("ord-mcp: failed to serialize version envelope: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        println!("ord-mcp {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let ord_bin = args
        .ord_bin
        .or_else(|| std::env::var_os("ORD_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("ord"));

    let fallback_repo = args.repo.clone().unwrap_or_else(|| PathBuf::from("."));
    let client = OrdClient::from_env(ord_bin, fallback_repo, args.lock_timeout);
    let policy = CapabilityPolicy {
        read_only: args.read_only,
        local_only: args.local_only,
        toolsets: ToolsetMask::from_toolsets(&args.toolsets),
    };
    let mut server = McpServer::new(client, policy).with_explicit_repo(args.repo);
    if let Some(poll_ms) = env_duration_ms("ORD_MCP_POLL_INTERVAL_MS") {
        server = server.with_poll_interval(poll_ms);
    }
    if let Some(hb_ms) = env_duration_ms("ORD_MCP_PROGRESS_HEARTBEAT_MS") {
        server = server.with_progress_heartbeat_interval(hb_ms);
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = server.run(BufReader::new(stdin.lock()), stdout) {
        eprintln!("ord-mcp: server error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
