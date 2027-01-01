//! Entry point for `ord-mcp`, a standalone MCP stdio server over `ord --json`.

use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::builder::{EnumValueParser, ValueParser};
use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, ArgMatches, Args as ClapArgs, Command, CommandFactory, FromArgMatches, Parser,
};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};

use ord_mcp::client::OrdClient;
use ord_mcp::server::{CapabilityPolicy, McpServer};
use ord_mcp::toolsets::{Toolset, ToolsetMask};

const VERSION_SCHEMA: &str = "ordinality.mcp.v1";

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

/// Standalone MCP stdio sidecar for Ordinality over the `ordinality.cli.v1` JSON contract.
#[derive(Debug)]
struct Args {
    /// Target Ordinality repository directory (defaults to current directory).
    repo: PathBuf,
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

impl CommandFactory for Args {
    fn command() -> Command {
        <Self as ClapArgs>::augment_args(
            Command::new("ord-mcp")
                .about(
                    "Standalone MCP stdio sidecar for Ordinality over the `ordinality.cli.v1` JSON contract.",
                )
                .disable_version_flag(true),
        )
    }

    fn command_for_update() -> Command {
        Self::command()
    }
}

impl Parser for Args {}

impl ClapArgs for Args {
    fn augment_args(cmd: Command) -> Command {
        cmd.arg(
            Arg::new("repo")
                .short('C')
                .long("repo")
                .value_name("REPO")
                .default_value(".")
                .value_parser(ValueParser::path_buf())
                .help("Target Ordinality repository directory (defaults to current directory)."),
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

    fn augment_args_for_update(cmd: Command) -> Command {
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
        Ok(Self {
            repo: matches
                .try_remove_one::<PathBuf>("repo")
                .map_err(map_err)?
                .ok_or_else(|| {
                    clap::Error::raw(ErrorKind::MissingRequiredArgument, "missing repo")
                })?,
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
