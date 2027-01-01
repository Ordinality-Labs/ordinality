//! Entry point for `ord-mcp`, a standalone MCP stdio server over `ord --json`
//! with one-command client `setup` and `doctor` subcommands.

use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::builder::{EnumValueParser, ValueParser};
use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, ArgMatches, Args as ClapArgs, Command as ClapCommand, CommandFactory,
    FromArgMatches, Parser,
};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

use ord_mcp::client::OrdClient;
use ord_mcp::doctor::{format_doctor_report, run_doctor_checks, DoctorArgs};
use ord_mcp::server::{CapabilityPolicy, McpServer};
use ord_mcp::setup::{run_setup, SetupArgs, MCP_CLI_SCHEMA};
use ord_mcp::toolsets::{Toolset, ToolsetMask};

struct VersionData {
    product: &'static str,
    version: &'static str,
}

impl Serialize for VersionData {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("VersionData", 2)?;
        state.serialize_field("product", self.product)?;
        state.serialize_field("version", self.version)?;
        state.end()
    }
}

struct VersionEnvelope {
    schema: &'static str,
    command: &'static str,
    ok: bool,
    data: VersionData,
}

impl Serialize for VersionEnvelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("VersionEnvelope", 4)?;
        state.serialize_field("schema", self.schema)?;
        state.serialize_field("command", self.command)?;
        state.serialize_field("ok", &self.ok)?;
        state.serialize_field("data", &self.data)?;
        state.end()
    }
}

/// Optional CLI subcommands; bare `ord-mcp` runs the stdio MCP server.
#[derive(Debug)]
enum Subcmd {
    /// Configure an MCP client (Claude Code, Codex, Cursor, VS Code, Windsurf, or Claude Desktop).
    Setup(SetupArgs),
    /// Verify `ord` binary availability, repository access, and MCP handshake.
    Doctor(DoctorArgs),
}

/// Standalone MCP stdio sidecar for Ordinality over the `ordinality.cli.v1` JSON contract.
#[derive(Debug)]
struct Args {
    /// Optional subcommand (`setup` or `doctor`). Omit to start the stdio MCP server.
    command: Option<Subcmd>,
    /// Target Ordinality repository directory (overrides MCP roots; defaults to current directory).
    repo: Option<PathBuf>,
    /// Path to the `ord` binary (defaults to `ORD_BIN` env var or `ord` on PATH).
    ord_bin: Option<PathBuf>,
    /// Repository lock timeout passed to `ord --lock-timeout`.
    lock_timeout: String,
    /// Print version information and exit.
    version: bool,
    /// Emit minified JSON output (supported with `--version`).
    json: bool,
    /// Expose and allow only read-only tools (`readOnlyHint == true`).
    read_only: bool,
    /// Expose and allow only local tools (`openWorldHint == false`).
    local_only: bool,
    /// Composable toolset profiles to expose (repeatable or comma-separated; defaults to `full`).
    toolsets: Vec<Toolset>,
}

fn env_duration_ms(var: &str) -> Option<Duration> {
    std::env::var(var)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(Duration::from_millis)
}

impl CommandFactory for Args {
    fn command() -> ClapCommand {
        <Self as ClapArgs>::augment_args(
            ClapCommand::new("ord-mcp")
                .about(
                    "Standalone MCP stdio sidecar for Ordinality over the `ordinality.cli.v1` JSON contract.",
                )
                .disable_version_flag(true),
        )
        .subcommand(SetupArgs::augment_args(
            ClapCommand::new("setup").about(
                "Configure an MCP client (Claude Code, Codex, Cursor, VS Code, Windsurf, or Claude Desktop).",
            ),
        ))
        .subcommand(DoctorArgs::augment_args(
            ClapCommand::new("doctor")
                .about("Verify `ord` binary availability, repository access, and MCP handshake."),
        ))
    }

    fn command_for_update() -> ClapCommand {
        Self::command()
    }
}

impl Parser for Args {}

impl ClapArgs for Args {
    fn augment_args(cmd: ClapCommand) -> ClapCommand {
        cmd.arg(
            Arg::new("repo")
                .short('C')
                .long("repo")
                .value_name("REPO")
                .value_parser(ValueParser::path_buf())
                .help(
                    "Target Ordinality repository directory (overrides MCP roots; defaults to current directory).",
                ),
        )
        .arg(
            Arg::new("ord_bin")
                .long("ord-bin")
                .value_name("ORD_BIN")
                .value_parser(ValueParser::path_buf())
                .help("Path to the `ord` binary (defaults to `ORD_BIN` env var or `ord` on PATH)."),
        )
        .arg(
            Arg::new("lock_timeout")
                .long("lock-timeout")
                .value_name("LOCK_TIMEOUT")
                .default_value("5s")
                .help("Repository lock timeout passed to `ord --lock-timeout`."),
        )
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::SetTrue)
                .help("Print version information and exit."),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Emit minified JSON output (supported with `--version`)."),
        )
        .arg(
            Arg::new("read_only")
                .long("read-only")
                .action(ArgAction::SetTrue)
                .help("Expose and allow only read-only tools (`readOnlyHint == true`)."),
        )
        .arg(
            Arg::new("local_only")
                .long("local-only")
                .action(ArgAction::SetTrue)
                .help("Expose and allow only local tools (`openWorldHint == false`)."),
        )
        .arg(
            Arg::new("toolsets")
                .long("toolset")
                .value_name("TOOLSETS")
                .value_parser(EnumValueParser::<Toolset>::new())
                .value_delimiter(',')
                .action(ArgAction::Append)
                .help(
                    "Composable toolset profiles to expose (repeatable or comma-separated; defaults to `full`).",
                ),
        )
    }

    fn augment_args_for_update(cmd: ClapCommand) -> ClapCommand {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for Args {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        let map_err = |err: clap::parser::MatchesError| {
            clap::Error::raw(ErrorKind::ValueValidation, err.to_string())
        };
        let command = match matches.remove_subcommand() {
            Some((name, mut sub_matches)) => match name.as_str() {
                "setup" => Some(Subcmd::Setup(SetupArgs::from_arg_matches_mut(
                    &mut sub_matches,
                )?)),
                "doctor" => Some(Subcmd::Doctor(DoctorArgs::from_arg_matches_mut(
                    &mut sub_matches,
                )?)),
                other => {
                    return Err(clap::Error::raw(
                        ErrorKind::InvalidSubcommand,
                        format!("unknown subcommand `{other}`"),
                    ));
                }
            },
            None => None,
        };
        Ok(Self {
            command,
            repo: matches.try_remove_one::<PathBuf>("repo").map_err(map_err)?,
            ord_bin: matches
                .try_remove_one::<PathBuf>("ord_bin")
                .map_err(map_err)?,
            lock_timeout: matches
                .try_remove_one::<String>("lock_timeout")
                .map_err(map_err)?
                .ok_or_else(|| {
                    clap::Error::raw(ErrorKind::MissingRequiredArgument, "missing lock-timeout")
                })?,
            version: matches.get_flag("version"),
            json: matches.get_flag("json"),
            read_only: matches.get_flag("read_only"),
            local_only: matches.get_flag("local_only"),
            toolsets: matches
                .try_remove_many::<Toolset>("toolsets")
                .map_err(map_err)?
                .map(Iterator::collect)
                .unwrap_or_default(),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

fn main() -> ExitCode {
    let args = Args::parse();

    if let Some(subcommand) = args.command {
        return match subcommand {
            Subcmd::Setup(setup_args) => match run_setup(&setup_args) {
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
            Subcmd::Doctor(doctor_args) => {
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
