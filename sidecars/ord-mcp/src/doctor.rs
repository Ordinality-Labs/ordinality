//! Diagnostics subcommand (`ord-mcp doctor`) verifying `ord`, repository access, and MCP handshake.
//!
//! Never reads `.ord/` directly; all repository inspection delegates to `ord --json`.

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clap::builder::ValueParser;
use clap::error::ErrorKind;
use clap::{Arg, ArgAction, ArgMatches, Args as ClapArgs, Command as ClapCommand, FromArgMatches};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use serde_json::{json, Value};

use crate::client::{OrdClient, ProcessHandle};
use crate::protocol::PROTOCOL_VERSION_2025_06_18;
use crate::server::{CapabilityPolicy, McpServer};
use crate::setup::MCP_CLI_SCHEMA;

/// CLI arguments for `ord-mcp doctor`.
#[derive(Debug, Clone)]
pub struct DoctorArgs {
    /// Target Ordinality repository directory (defaults to current directory).
    pub repo: PathBuf,
    /// Path to the `ord` binary (defaults to `ORD_BIN` env var or `ord` on PATH).
    pub ord_bin: Option<PathBuf>,
    /// Repository lock timeout passed to `ord --lock-timeout`.
    pub lock_timeout: String,
    /// Emit structured JSON output (`ordinality.mcp.v1`).
    pub json: bool,
}

impl ClapArgs for DoctorArgs {
    fn augment_args(cmd: ClapCommand) -> ClapCommand {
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
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Emit structured JSON output (`ordinality.mcp.v1`)."),
        )
    }

    fn augment_args_for_update(cmd: ClapCommand) -> ClapCommand {
        Self::augment_args(cmd)
    }
}

impl FromArgMatches for DoctorArgs {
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
                .unwrap_or_else(|| PathBuf::from(".")),
            ord_bin: matches
                .try_remove_one::<PathBuf>("ord_bin")
                .map_err(map_err)?,
            lock_timeout: matches
                .try_remove_one::<String>("lock_timeout")
                .map_err(map_err)?
                .unwrap_or_else(|| "5s".to_owned()),
            json: matches.get_flag("json"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

/// Single diagnostic check result.
#[derive(Debug, Clone)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
    pub hint: Option<String>,
}

impl Serialize for DoctorCheck {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let field_count = 3 + usize::from(self.hint.is_some());
        let mut state = serializer.serialize_struct("DoctorCheck", field_count)?;
        state.serialize_field("name", self.name)?;
        state.serialize_field("ok", &self.ok)?;
        state.serialize_field("detail", &self.detail)?;
        if let Some(hint) = &self.hint {
            state.serialize_field("hint", hint)?;
        }
        state.end()
    }
}

/// Aggregated report produced by `ord-mcp doctor`.
#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub ok: bool,
    pub ord_bin: String,
    pub repo: String,
    pub checks: Vec<DoctorCheck>,
}

impl Serialize for DoctorReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("DoctorReport", 4)?;
        state.serialize_field("ok", &self.ok)?;
        state.serialize_field("ord_bin", &self.ord_bin)?;
        state.serialize_field("repo", &self.repo)?;
        state.serialize_field("checks", &self.checks)?;
        state.end()
    }
}

struct DoctorEnvelope<'a> {
    schema: &'static str,
    command: &'static str,
    ok: bool,
    data: &'a DoctorReport,
}

impl Serialize for DoctorEnvelope<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("DoctorEnvelope", 4)?;
        state.serialize_field("schema", self.schema)?;
        state.serialize_field("command", self.command)?;
        state.serialize_field("ok", &self.ok)?;
        state.serialize_field("data", self.data)?;
        state.end()
    }
}

/// Runs all `ord-mcp doctor` checks and returns the structured report.
pub fn run_doctor_checks(args: &DoctorArgs) -> DoctorReport {
    let ord_bin = args
        .ord_bin
        .clone()
        .or_else(|| std::env::var_os("ORD_BIN").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("ord"));

    let mut checks = Vec::with_capacity(3);

    // 1. Check `ord` binary availability.
    checks.push(check_ord_binary(&ord_bin));

    // 2. Check repository access via `ord status --no-snapshot --json`.
    let client = OrdClient::from_env(
        ord_bin.clone(),
        args.repo.clone(),
        args.lock_timeout.clone(),
    );
    checks.push(check_repository_access(&client));

    // 3. Check in-process MCP JSON-RPC 2.0 handshake.
    checks.push(check_mcp_handshake(&client));

    let all_ok = checks.iter().all(|c| c.ok);
    DoctorReport {
        ok: all_ok,
        ord_bin: ord_bin.display().to_string(),
        repo: args.repo.display().to_string(),
        checks,
    }
}

/// Formats a [`DoctorReport`] as either minified JSON (`ordinality.mcp.v1`) or human-readable text.
pub fn format_doctor_report(report: &DoctorReport, as_json: bool) -> Result<String, String> {
    if as_json {
        let envelope = DoctorEnvelope {
            schema: MCP_CLI_SCHEMA,
            command: "doctor",
            ok: report.ok,
            data: report,
        };
        return serde_json::to_string(&envelope)
            .map_err(|err| format!("failed to serialize doctor JSON envelope: {err}"));
    }

    let mut out = format!(
        "ord-mcp doctor (ord: {}, repo: {})\n",
        report.ord_bin, report.repo
    );
    for check in &report.checks {
        let status = if check.ok { "OK" } else { "FAIL" };
        out.push_str(&format!("  [{status}] {}: {}\n", check.name, check.detail));
        if let Some(hint) = &check.hint {
            out.push_str(&format!("         hint: {hint}\n"));
        }
    }
    Ok(out)
}

fn check_ord_binary(ord_bin: &Path) -> DoctorCheck {
    let output = Command::new(ord_bin)
        .args(["--version"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let detail = if stdout.is_empty() {
                format!("`{}` executed successfully", ord_bin.display())
            } else {
                stdout
            };
            DoctorCheck {
                name: "ord_binary",
                ok: true,
                detail,
                hint: None,
            }
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            DoctorCheck {
                name: "ord_binary",
                ok: false,
                detail: format!(
                    "`{}` exited with {:?}: {}",
                    ord_bin.display(),
                    out.status.code(),
                    stderr
                ),
                hint: Some(
                    "ensure `ord` is installed on PATH or pass `--ord-bin /path/to/ord`".to_owned(),
                ),
            }
        }
        Err(err) => DoctorCheck {
            name: "ord_binary",
            ok: false,
            detail: format!("failed to execute `{}`: {err}", ord_bin.display()),
            hint: Some(
                "ensure `ord` is installed on PATH or pass `--ord-bin /path/to/ord`".to_owned(),
            ),
        },
    }
}

fn check_repository_access(client: &OrdClient) -> DoctorCheck {
    let handle = ProcessHandle::new();
    let args = vec!["status".to_owned(), "--no-snapshot".to_owned()];
    match client.call_json_cancellable(&args, &handle) {
        Ok(_) => DoctorCheck {
            name: "repository_access",
            ok: true,
            detail: format!(
                "`ord status --no-snapshot --json` succeeded in `{}`",
                client.repo_dir().display()
            ),
            hint: None,
        },
        Err(err) => DoctorCheck {
            name: "repository_access",
            ok: false,
            detail: err.message(),
            hint: err.hint().map(str::to_owned),
        },
    }
}

fn check_mcp_handshake(client: &OrdClient) -> DoctorCheck {
    let server = McpServer::new(client.clone(), CapabilityPolicy::default());
    let frames = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION_2025_06_18,
                "capabilities": {},
                "clientInfo": { "name": "ord-mcp-doctor", "version": env!("CARGO_PKG_VERSION") }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "ping"
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list"
        }),
    ];
    let mut input = String::new();
    for frame in &frames {
        input.push_str(&frame.to_string());
        input.push('\n');
    }

    let shared_out = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let writer = SharedWriter(std::sync::Arc::clone(&shared_out));
    if let Err(err) = server.run(Cursor::new(input.into_bytes()), writer) {
        return DoctorCheck {
            name: "mcp_handshake",
            ok: false,
            detail: format!("in-process MCP server failed: {err}"),
            hint: None,
        };
    }

    let output = shared_out.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let stdout = String::from_utf8_lossy(&output);
    let parsed: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();

    let init_ok = parsed.iter().any(|v| {
        v.get("id") == Some(&json!(1))
            && v.pointer("/result/protocolVersion").and_then(Value::as_str)
                == Some(PROTOCOL_VERSION_2025_06_18)
            && v.pointer("/result/capabilities/resources/subscribe")
                .and_then(Value::as_bool)
                == Some(true)
    });
    let ping_ok = parsed
        .iter()
        .any(|v| v.get("id") == Some(&json!(2)) && v.get("result").is_some());
    let tools_count = parsed
        .iter()
        .find(|v| v.get("id") == Some(&json!(3)))
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array)
        .map(Vec::len);

    if init_ok
        && ping_ok
        && let Some(count) = tools_count
    {
        DoctorCheck {
            name: "mcp_handshake",
            ok: true,
            detail: format!(
                "MCP {PROTOCOL_VERSION_2025_06_18} handshake succeeded ({count} tools, resources.subscribe enabled)"
            ),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "mcp_handshake",
            ok: false,
            detail: format!(
                "unexpected MCP handshake responses (init_ok={init_ok}, ping_ok={ping_ok}, tools={tools_count:?})"
            ),
            hint: None,
        }
    }
}

struct SharedWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
