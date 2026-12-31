//! Entry point for `ord-mcp`, a standalone MCP stdio server over `ord --json`.

use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use serde::Serialize;

use ord_mcp::client::OrdClient;
use ord_mcp::server::{CapabilityPolicy, McpServer};
use ord_mcp::toolsets::{Toolset, ToolsetMask};

const VERSION_SCHEMA: &str = "ordinality.mcp.v1";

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

/// Standalone MCP stdio sidecar for Ordinality over the `ordinality.cli.v1` JSON contract.
#[derive(Debug, Parser)]
#[command(name = "ord-mcp", about, disable_version_flag = true)]
struct Args {
    /// Target Ordinality repository directory (defaults to current directory).
    #[arg(short = 'C', long = "repo", default_value = ".")]
    repo: PathBuf,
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

fn main() -> ExitCode {
    let args = Args::parse();
    if args.version {
        if args.json {
            let envelope = VersionEnvelope {
                schema: VERSION_SCHEMA,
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

    let client = OrdClient::from_env(ord_bin, args.repo, args.lock_timeout);
    let policy = CapabilityPolicy {
        read_only: args.read_only,
        local_only: args.local_only,
        toolsets: ToolsetMask::from_toolsets(&args.toolsets),
    };
    let server = McpServer::new(client, policy);

    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = server.run(BufReader::new(stdin.lock()), stdout) {
        eprintln!("ord-mcp: server error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
