//! Runner-side feature-qualification evidence adapter (task 6.10).
//!
//! The adapter lists and runs the exact Cargo feature/package selections used
//! by the release check lanes directly on the workspace build, parses
//! nextest's machine-readable output, and submits canonical
//! `package::binary$test` IDs to the sans-I/O comparator in
//! `pqvcs-server-qualification`. It never treats a zero process status, a substring
//! selector, an ignored test, or E5 inventory evidence as a substitute for an
//! exact listed/outcome match.
//!
//! Compilation phases execute sequentially against Cargo's ambient target
//! directory so each feature selection finishes all `list` and `run` calls
//! before the next feature set compiles, keeping compile-time `CARGO_BIN_EXE`
//! paths stable until every test in that phase finishes.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Output};
use std::sync::atomic::{AtomicU64, Ordering};

mod test_list;
mod weighted_partition;

pub use test_list::parse_test_list;

#[cfg(test)]
use test_list::list_command;
use test_list::{
    list_command_with_archive, load_precomputed_test_list,
    validate_precomputed_list_against_archive, verify_outcomes_in_precomputed_listing,
};
use weighted_partition::{
    plan_weighted_shard, write_weighted_nextest_config, ShardWeights, WEIGHTED_SHARD_PROFILE_NAME,
};

use pqvcs_nextest_adapter_common::{
    decode_utf8, parse_test_events, run_cargo_with_env as run_cargo_process,
    run_nextest_with_env as run_nextest_process, TestEventKind,
};
use pqvcs_server_qualification::feature_qualification::{
    compile_qualification, feature_qualification_plan, m4_feature_qualification, ListedTest,
    OutcomeStatus, QualificationVerification, RunEvidence, RunKind, RunPlan, TestOutcome,
    QUALIFICATION_EXECUTION_SCHEMA_VERSION, QUALIFICATION_SCHEMA_VERSION,
};
use serde_json::{json, Value};

/// Schema/version identifier for serialized per-lane or per-shard evidence files.
pub const LANE_EVIDENCE_SCHEMA_VERSION: &str = "m4-feature-qualification-lane-evidence/v1";

/// Nextest partition strategy (`count`, `hash`, or `weighted`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PartitionStrategy {
    /// Per-binary count partitioning (`count:<index>/<total>`).
    Count,
    /// Test-name hash partitioning (`hash:<index>/<total>`).
    Hash,
    /// Duration-weighted greedy partitioning (`weighted:<index>/<total>`).
    Weighted,
}

impl PartitionStrategy {
    /// Canonical CLI and JSON identifier for this partition strategy.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Hash => "hash",
            Self::Weighted => "weighted",
        }
    }

    /// Parse a partition strategy identifier (`count`, `hash`, or `weighted`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "count" => Some(Self::Count),
            "hash" => Some(Self::Hash),
            "weighted" => Some(Self::Weighted),
            _ => None,
        }
    }
}

/// Nextest partition specification (`count:<index>/<total>`, `hash:<index>/<total>`, or `weighted:<index>/<total>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PartitionSpec {
    /// Partitioning strategy (`count`, `hash`, or `weighted`).
    pub strategy: PartitionStrategy,
    /// 1-based shard index.
    pub index: u32,
    /// Total number of shards.
    pub total: u32,
}

impl PartitionSpec {
    /// Parse a `count:<index>/<total>`, `hash:<index>/<total>`, or `weighted:<index>/<total>` partition specification.
    pub fn parse(raw: &str) -> Result<Self, AdapterError> {
        let Some((strategy_raw, rest)) = raw.split_once(':') else {
            return Err(AdapterError::InvalidArgs(format!(
                "invalid --partition value {raw:?}; expected count:<k>/<n>, hash:<k>/<n>, or weighted:<k>/<n>"
            )));
        };
        let Some(strategy) = PartitionStrategy::parse(strategy_raw) else {
            return Err(AdapterError::InvalidArgs(format!(
                "invalid --partition value {raw:?}; expected count:<k>/<n>, hash:<k>/<n>, or weighted:<k>/<n>"
            )));
        };
        let Some((index_raw, total_raw)) = rest.split_once('/') else {
            return Err(AdapterError::InvalidArgs(format!(
                "invalid --partition value {raw:?}; expected count:<k>/<n>, hash:<k>/<n>, or weighted:<k>/<n>"
            )));
        };
        let index = index_raw.parse::<u32>().map_err(|_| {
            AdapterError::InvalidArgs(format!(
                "invalid --partition index in {raw:?}; expected positive integer"
            ))
        })?;
        let total = total_raw.parse::<u32>().map_err(|_| {
            AdapterError::InvalidArgs(format!(
                "invalid --partition total in {raw:?}; expected positive integer"
            ))
        })?;
        if total == 0 || index == 0 || index > total {
            return Err(AdapterError::InvalidArgs(format!(
                "invalid --partition range {raw:?}; expected 1 <= k <= n"
            )));
        }
        Ok(Self {
            strategy,
            index,
            total,
        })
    }

    /// Render the nextest `--partition` argument value.
    pub fn as_arg(self) -> String {
        format!("{}:{}/{}", self.strategy.as_str(), self.index, self.total)
    }
}

/// Parsed CLI command for the feature-qualification adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Run all four canonical lanes sequentially and verify in-process.
    VerifyAll {
        /// Optional Cargo config override forwarded to nextest.
        cargo_args: Vec<String>,
    },
    /// Execute a single lane (optionally from an archive and/or partition) and
    /// write machine-readable evidence to `evidence_dir`.
    WriteLaneEvidence {
        /// Target canonical lane.
        lane: RunKind,
        /// Optional prebuilt nextest `.tar.zst` archive.
        archive_file: Option<PathBuf>,
        /// Optional destination directory for extracting `archive_file` so
        /// subsequent invocations can reuse it via `--extracted-archive-dir`.
        extract_to: Option<PathBuf>,
        /// Optional directory containing an already-extracted nextest archive.
        extracted_archive_dir: Option<PathBuf>,
        /// Optional precomputed `cargo nextest list --message-format json` file.
        test_list_json: Option<PathBuf>,
        /// Optional partition for `DefaultWorkspace`.
        partition: Option<PartitionSpec>,
        /// Optional JSON timing weights manifest for `weighted` partitioning.
        shard_weights: Option<PathBuf>,
        /// Destination directory for the serialized evidence JSON file.
        evidence_dir: PathBuf,
        /// Optional Cargo config override forwarded to nextest when not using an archive.
        cargo_args: Vec<String>,
    },
    /// Load and merge serialized lane/shard evidence files from `evidence_dir`
    /// and run the canonical `m4_feature_qualification().evaluate_execution` gate.
    VerifyEvidenceDir {
        /// Directory containing serialized lane/shard evidence JSON files.
        evidence_dir: PathBuf,
    },
}

/// Summary returned after writing a single lane or shard evidence file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneEvidenceSummary {
    /// Lane that was executed.
    pub lane: RunKind,
    /// Partition spec when executed as a shard.
    pub partition: Option<PartitionSpec>,
    /// Number of selected tests in the full lane listing.
    pub listed_tests: usize,
    /// Number of raw terminal test outcomes recorded by this invocation.
    pub outcomes: usize,
    /// Path of the written JSON evidence file.
    pub output_path: PathBuf,
}

/// Outcome of dispatching a parsed CLI command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliOutcome {
    /// Full four-lane qualification succeeded.
    Verified(QualificationVerification),
    /// Single lane or shard evidence was recorded.
    LaneRecorded(LaneEvidenceSummary),
}

/// Adapter failure before or during promotion evaluation.
#[derive(Debug)]
pub enum AdapterError {
    /// Invalid adapter CLI flags or flag combinations.
    InvalidArgs(String),
    /// A filesystem operation failed.
    Io {
        /// Operation being performed.
        operation: &'static str,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A Cargo/nextest subprocess could not be spawned.
    Spawn {
        /// Executable being spawned.
        program: &'static str,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A Cargo/nextest subprocess exited unsuccessfully.
    CommandFailed {
        /// Qualification phase.
        phase: &'static str,
        /// Run selection and exact selector being executed.
        context: String,
        /// Process exit status.
        status: String,
        /// Captured subprocess diagnostic output.
        diagnostic: String,
    },
    /// Caller-supplied Cargo arguments are outside the supported override.
    UnsupportedCargoArgs,
    /// Machine-readable evidence was malformed.
    Evidence {
        /// Evidence stream being parsed.
        stream: &'static str,
        /// Parse or shape failure detail.
        detail: String,
    },
    /// The sans-I/O qualification comparator refused promotion.
    Qualification(String),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgs(detail) => write!(f, "invalid arguments: {detail}"),
            Self::Io { operation, source } => write!(f, "{operation}: {source}"),
            Self::Spawn { program, source } => write!(f, "spawn {program}: {source}"),
            Self::CommandFailed {
                phase,
                context,
                status,
                diagnostic,
            } => {
                write!(
                    f,
                    "{phase} command failed for {context} with status {status}"
                )?;
                if diagnostic.is_empty() {
                    Ok(())
                } else {
                    write!(f, ": {diagnostic}")
                }
            }
            Self::UnsupportedCargoArgs => f.write_str(
                "unsupported cargo arguments; only `--config build.rustc-wrapper=''` is accepted",
            ),
            Self::Evidence { stream, detail } => write!(f, "invalid {stream} evidence: {detail}"),
            Self::Qualification(detail) => f.write_str(detail),
        }
    }
}

impl Error for AdapterError {}

fn io_error(operation: &'static str) -> impl FnOnce(io::Error) -> AdapterError {
    move |source| AdapterError::Io { operation, source }
}

fn evidence_error(stream: &'static str, detail: impl Into<String>) -> AdapterError {
    AdapterError::Evidence {
        stream,
        detail: detail.into(),
    }
}

fn ci_profile_enabled() -> bool {
    std::env::var_os("CI").is_some_and(|value| !value.is_empty())
}

pub(crate) fn nextest_program(archive_based: bool, args: &[OsString]) -> &'static str {
    if archive_based && args.first().is_some_and(|arg| arg == "nextest") {
        "cargo-nextest"
    } else {
        "cargo"
    }
}

fn run_cargo(
    args: Vec<OsString>,
    libtest_json: bool,
    extra_env: &[(&str, &str)],
) -> Result<Output, AdapterError> {
    run_cargo_process(args, libtest_json, extra_env).map_err(|source| AdapterError::Spawn {
        program: "cargo",
        source,
    })
}

fn run_cargo_nextest(
    args: Vec<OsString>,
    libtest_json: bool,
    extra_env: &[(&str, &str)],
) -> Result<Output, AdapterError> {
    run_nextest_process(args, libtest_json, extra_env).map_err(|source| AdapterError::Spawn {
        program: "cargo-nextest",
        source,
    })
}

type CargoRunner<'a> =
    dyn FnMut(Vec<OsString>, bool, &[(&str, &str)]) -> Result<Output, AdapterError> + 'a;

const RUSTC_WRAPPER_OVERRIDE: &str = "build.rustc-wrapper=''";
const DIAGNOSTIC_STREAM_LIMIT: usize = 2_000;

fn validate_cargo_args(cargo_args: &[String]) -> Result<(), AdapterError> {
    if cargo_args.is_empty()
        || (cargo_args.len() == 2
            && cargo_args[0] == "--config"
            && cargo_args[1] == RUSTC_WRAPPER_OVERRIDE)
    {
        Ok(())
    } else {
        Err(AdapterError::UnsupportedCargoArgs)
    }
}

fn capped_lossy(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.len() <= DIAGNOSTIC_STREAM_LIMIT {
        return trimmed.to_owned();
    }
    let mut end = DIAGNOSTIC_STREAM_LIMIT;
    while !trimmed.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    format!("{}\n... truncated", &trimmed[..end])
}

fn output_diagnostic(output: &Output) -> String {
    let stderr = capped_lossy(&output.stderr);
    let stdout = capped_lossy(&output.stdout);
    match (stderr.is_empty(), stdout.is_empty()) {
        (false, false) => format!("stderr:\n{stderr}\nstdout:\n{stdout}"),
        (false, true) => format!("stderr:\n{stderr}"),
        (true, false) => format!("stdout:\n{stdout}"),
        (true, true) => String::new(),
    }
}

fn require_success(
    output: &Output,
    phase: &'static str,
    context: &str,
) -> Result<(), AdapterError> {
    if output.status.success() {
        Ok(())
    } else {
        Err(AdapterError::CommandFailed {
            phase,
            context: context.to_owned(),
            status: output.status.to_string(),
            diagnostic: output_diagnostic(output),
        })
    }
}

fn utf8(bytes: &[u8], stream: &'static str) -> Result<String, AdapterError> {
    decode_utf8(bytes).map_err(|detail| evidence_error(stream, detail))
}

/// Owned parsed selected-list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedListedTest {
    /// Canonical nextest execution ID.
    pub test_id: String,
    /// Whether the entry is compile-time ignored.
    pub ignored: bool,
}

/// Owned parsed final execution outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedOutcome {
    /// Canonical nextest execution ID.
    pub test_id: String,
    /// Final outcome state.
    pub status: OutcomeStatus,
}

#[derive(Debug)]
struct ExecutionEvents {
    outcomes: Vec<OwnedOutcome>,
    started_test_ids: BTreeSet<String>,
}

fn parse_execution_events(input: &str) -> Result<ExecutionEvents, AdapterError> {
    let events = parse_test_events(input).map_err(|detail| evidence_error("execution", detail))?;
    let mut outcomes = Vec::new();
    let mut started_test_ids = BTreeSet::new();
    for event in events {
        let name = event.name.ok_or_else(|| {
            evidence_error(
                "execution",
                format!("line {}: missing name", event.line_number),
            )
        })?;
        let status = match event.kind {
            TestEventKind::Started => {
                started_test_ids.insert(name);
                continue;
            }
            TestEventKind::Ok => OutcomeStatus::Passed,
            TestEventKind::Failed | TestEventKind::Timeout => OutcomeStatus::Failed,
            TestEventKind::Ignored => OutcomeStatus::Skipped,
        };
        outcomes.push(OwnedOutcome {
            test_id: name,
            status,
        });
    }
    outcomes.sort_by(|left, right| left.test_id.cmp(&right.test_id));
    Ok(ExecutionEvents {
        outcomes,
        started_test_ids,
    })
}

fn complete_ignored_outcomes(
    listing: &[OwnedListedTest],
    events: ExecutionEvents,
) -> Vec<OwnedOutcome> {
    let listed_ids: BTreeSet<&str> = listing
        .iter()
        .map(|listed| listed.test_id.as_str())
        .collect();
    let mut outcomes = events.outcomes;
    outcomes.retain(|outcome| {
        outcome.status != OutcomeStatus::Skipped || listed_ids.contains(outcome.test_id.as_str())
    });
    let terminal_ids: BTreeSet<String> = outcomes
        .iter()
        .map(|outcome| outcome.test_id.clone())
        .collect();
    for listed in listing {
        if listed.ignored
            && events.started_test_ids.contains(&listed.test_id)
            && !terminal_ids.contains(listed.test_id.as_str())
        {
            outcomes.push(OwnedOutcome {
                test_id: listed.test_id.clone(),
                status: OutcomeStatus::Skipped,
            });
        }
    }
    outcomes.sort_by(|left, right| left.test_id.cmp(&right.test_id));
    outcomes
}

/// Parse final per-test events from nextest `libtest-json-plus` output.
///
/// Canonical IDs already include package, binary and selector. Unknown
/// terminal events are evidence corruption rather than successful outcomes.
pub fn parse_execution_results(input: &str) -> Result<Vec<OwnedOutcome>, AdapterError> {
    parse_execution_events(input).map(|events| events.outcomes)
}

mod commands;

use commands::{
    feature_args, lane_run_env, package_args, push_archive_source_args,
    run_command_with_config_override, target_args,
};
#[cfg(test)]
use commands::{lane_run_env_with_override, run_command, run_command_with_options};

const PHASE_RUN_ORDER: &[RunKind] = &[
    RunKind::DefaultWorkspace,
    RunKind::ProductionRefusals,
    RunKind::NoDefaultBackend,
    RunKind::FaultInjection,
];

/// Parse a canonical lane identifier (either kebab-case `RunKind::id()` or
/// PascalCase `RunKind` variant name).
pub fn parse_lane_id(raw: &str) -> Result<RunKind, AdapterError> {
    match raw {
        "default-workspace" | "DefaultWorkspace" => Ok(RunKind::DefaultWorkspace),
        "no-default-backend" | "NoDefaultBackend" => Ok(RunKind::NoDefaultBackend),
        "fault-injection" | "FaultInjection" => Ok(RunKind::FaultInjection),
        "production-refusals" | "ProductionRefusals" => Ok(RunKind::ProductionRefusals),
        _ => Err(AdapterError::InvalidArgs(format!(
            "unknown --lane value {raw:?}; expected one of default-workspace, no-default-backend, fault-injection, production-refusals (or DefaultWorkspace, NoDefaultBackend, FaultInjection, ProductionRefusals)"
        ))),
    }
}

fn take_flag_value<'a>(
    flag: &str,
    iter: &mut std::slice::Iter<'a, String>,
) -> Result<&'a str, AdapterError> {
    let value = iter
        .next()
        .ok_or_else(|| AdapterError::InvalidArgs(format!("{flag} requires a value")))?;
    if value.is_empty() {
        return Err(AdapterError::InvalidArgs(format!(
            "{flag} requires a non-empty value"
        )));
    }
    Ok(value.as_str())
}

/// Parse adapter CLI arguments into a validated [`CliCommand`].
pub fn parse_cli_args(args: &[String]) -> Result<CliCommand, AdapterError> {
    let mut lane: Option<RunKind> = None;
    let mut archive_file: Option<PathBuf> = None;
    let mut extract_to: Option<PathBuf> = None;
    let mut extracted_archive_dir: Option<PathBuf> = None;
    let mut test_list_json: Option<PathBuf> = None;
    let mut partition: Option<PartitionSpec> = None;
    let mut shard_weights: Option<PathBuf> = None;
    let mut write_evidence: Option<PathBuf> = None;
    let mut verify_evidence: Option<PathBuf> = None;
    let mut cargo_args: Vec<String> = Vec::new();

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--lane" {
            let value = take_flag_value("--lane", &mut iter)?;
            if lane.replace(parse_lane_id(value)?).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--lane cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--lane=") {
            if lane.replace(parse_lane_id(value)?).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--lane cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--archive-file" {
            let value = take_flag_value("--archive-file", &mut iter)?;
            if archive_file.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--archive-file cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--archive-file=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--archive-file requires a non-empty path".to_owned(),
                ));
            }
            if archive_file.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--archive-file cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--extract-to" {
            let value = take_flag_value("--extract-to", &mut iter)?;
            if extract_to.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--extract-to cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--extract-to=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--extract-to requires a non-empty directory path".to_owned(),
                ));
            }
            if extract_to.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--extract-to cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--extracted-archive-dir" {
            let value = take_flag_value("--extracted-archive-dir", &mut iter)?;
            if extracted_archive_dir
                .replace(PathBuf::from(value))
                .is_some()
            {
                return Err(AdapterError::InvalidArgs(
                    "--extracted-archive-dir cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--extracted-archive-dir=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--extracted-archive-dir requires a non-empty directory path".to_owned(),
                ));
            }
            if extracted_archive_dir
                .replace(PathBuf::from(value))
                .is_some()
            {
                return Err(AdapterError::InvalidArgs(
                    "--extracted-archive-dir cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--test-list-json" {
            let value = take_flag_value("--test-list-json", &mut iter)?;
            if test_list_json.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--test-list-json cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--test-list-json=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--test-list-json requires a non-empty path".to_owned(),
                ));
            }
            if test_list_json.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--test-list-json cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--partition" {
            let value = take_flag_value("--partition", &mut iter)?;
            if partition.replace(PartitionSpec::parse(value)?).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--partition cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--partition=") {
            if partition.replace(PartitionSpec::parse(value)?).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--partition cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--shard-weights" {
            let value = take_flag_value("--shard-weights", &mut iter)?;
            if shard_weights.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--shard-weights cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--shard-weights=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--shard-weights requires a non-empty path".to_owned(),
                ));
            }
            if shard_weights.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--shard-weights cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--write-evidence" {
            let value = take_flag_value("--write-evidence", &mut iter)?;
            if write_evidence.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--write-evidence cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--write-evidence=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--write-evidence requires a non-empty directory path".to_owned(),
                ));
            }
            if write_evidence.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--write-evidence cannot be specified more than once".to_owned(),
                ));
            }
        } else if arg == "--verify-evidence" {
            let value = take_flag_value("--verify-evidence", &mut iter)?;
            if verify_evidence.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--verify-evidence cannot be specified more than once".to_owned(),
                ));
            }
        } else if let Some(value) = arg.strip_prefix("--verify-evidence=") {
            if value.is_empty() {
                return Err(AdapterError::InvalidArgs(
                    "--verify-evidence requires a non-empty directory path".to_owned(),
                ));
            }
            if verify_evidence.replace(PathBuf::from(value)).is_some() {
                return Err(AdapterError::InvalidArgs(
                    "--verify-evidence cannot be specified more than once".to_owned(),
                ));
            }
        } else {
            cargo_args.push(arg.clone());
        }
    }

    if let Some(evidence_dir) = verify_evidence {
        if lane.is_some()
            || archive_file.is_some()
            || extract_to.is_some()
            || extracted_archive_dir.is_some()
            || test_list_json.is_some()
            || partition.is_some()
            || shard_weights.is_some()
            || write_evidence.is_some()
            || !cargo_args.is_empty()
        {
            return Err(AdapterError::InvalidArgs(
                "--verify-evidence cannot be combined with --lane, --archive-file, --extract-to, --extracted-archive-dir, --test-list-json, --partition, --shard-weights, --write-evidence, or Cargo overrides".to_owned(),
            ));
        }
        return Ok(CliCommand::VerifyEvidenceDir { evidence_dir });
    }

    validate_cargo_args(&cargo_args)?;

    if lane.is_some()
        || write_evidence.is_some()
        || archive_file.is_some()
        || extract_to.is_some()
        || extracted_archive_dir.is_some()
        || test_list_json.is_some()
        || partition.is_some()
        || shard_weights.is_some()
    {
        let lane = lane.ok_or_else(|| {
            AdapterError::InvalidArgs(
                "--write-evidence, --archive-file, --extract-to, --extracted-archive-dir, --test-list-json, --partition, and --shard-weights require --lane <id>".to_owned(),
            )
        })?;
        let evidence_dir = write_evidence.ok_or_else(|| {
            AdapterError::InvalidArgs("--lane requires --write-evidence <dir>".to_owned())
        })?;
        if archive_file.is_some() && extracted_archive_dir.is_some() {
            return Err(AdapterError::InvalidArgs(
                "--archive-file and --extracted-archive-dir are mutually exclusive".to_owned(),
            ));
        }
        if extract_to.is_some() && archive_file.is_none() {
            return Err(AdapterError::InvalidArgs(
                "--extract-to requires --archive-file <path>".to_owned(),
            ));
        }
        let uses_archive = archive_file.is_some() || extracted_archive_dir.is_some();
        if uses_archive
            && !matches!(
                lane,
                RunKind::DefaultWorkspace | RunKind::ProductionRefusals
            )
        {
            return Err(AdapterError::InvalidArgs(format!(
                "--archive-file and --extracted-archive-dir are only supported for default-workspace and production-refusals, not {}",
                lane.id()
            )));
        }
        if uses_archive && !cargo_args.is_empty() {
            return Err(AdapterError::InvalidArgs(
                "--archive-file and --extracted-archive-dir cannot be combined with Cargo --config overrides".to_owned(),
            ));
        }
        if partition.is_some() && lane != RunKind::DefaultWorkspace {
            return Err(AdapterError::InvalidArgs(format!(
                "--partition is only supported for default-workspace, not {}",
                lane.id()
            )));
        }
        if shard_weights.is_some()
            && !matches!(
                partition,
                Some(PartitionSpec {
                    strategy: PartitionStrategy::Weighted,
                    ..
                })
            )
        {
            return Err(AdapterError::InvalidArgs(
                "--shard-weights requires --partition weighted:<k>/<n>".to_owned(),
            ));
        }
        return Ok(CliCommand::WriteLaneEvidence {
            lane,
            archive_file,
            extract_to,
            extracted_archive_dir,
            test_list_json,
            partition,
            shard_weights,
            evidence_dir,
            cargo_args,
        });
    }

    Ok(CliCommand::VerifyAll { cargo_args })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveSource<'a> {
    Extract {
        archive_file: &'a Path,
        extract_to: &'a Path,
        workspace_root: &'a Path,
    },
    Extracted {
        extracted_dir: &'a Path,
        workspace_root: &'a Path,
    },
}

impl<'a> ArchiveSource<'a> {
    fn into_reused(self) -> Self {
        match self {
            Self::Extract {
                extract_to,
                workspace_root,
                ..
            } => Self::Extracted {
                extracted_dir: extract_to,
                workspace_root,
            },
            Self::Extracted {
                extracted_dir,
                workspace_root,
            } => Self::Extracted {
                extracted_dir,
                workspace_root,
            },
        }
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, AdapterError> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self(candidate)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(AdapterError::Io {
                        operation: "create temporary archive extraction directory",
                        source: err,
                    });
                }
            }
        }
        Err(AdapterError::Io {
            operation: "create temporary archive extraction directory",
            source: io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exhausted temporary directory candidates",
            ),
        })
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_debug_evidence(
    directory: Option<&Path>,
    run: RunKind,
    stream: &str,
    bytes: &[u8],
) -> Result<(), AdapterError> {
    let Some(directory) = directory else {
        return Ok(());
    };
    fs::create_dir_all(directory)
        .map_err(io_error("create feature-qualification evidence directory"))?;
    fs::write(directory.join(format!("{}-{stream}", run.id())), bytes)
        .map_err(io_error("write feature-qualification evidence"))
}

#[derive(Debug)]
struct ExecutedRun {
    kind: RunKind,
    selector: String,
    listing: Vec<OwnedListedTest>,
    outcomes: Vec<OwnedOutcome>,
    exit_success: bool,
    exit_status: String,
    diagnostic: String,
}

#[derive(Debug)]
struct RecordedLaneEvidence {
    kind: RunKind,
    selector: String,
    partition: Option<PartitionSpec>,
    exit_success: bool,
    exit_status: String,
    diagnostic: String,
    listing: Vec<OwnedListedTest>,
    events: ExecutionEvents,
}

#[allow(clippy::too_many_arguments)]
fn execute_lane_raw(
    plan: &RunPlan,
    cargo_args: &[String],
    ci_profile: bool,
    archive: Option<ArchiveSource<'_>>,
    test_list_json: Option<&Path>,
    partition: Option<PartitionSpec>,
    shard_weights: Option<&Path>,
    debug_evidence_dir: Option<&Path>,
    runner: &mut CargoRunner<'_>,
) -> Result<RecordedLaneEvidence, AdapterError> {
    let kind = plan.kind;
    let selector = plan.filter_expression();
    let context = match partition {
        Some(spec) => format!("{} ({}) selector {}", kind.id(), spec.as_arg(), selector),
        None => format!("{} selector {}", kind.id(), selector),
    };
    let (listing, precomputed_for_post_check, run_archive) = if let Some(list_path) = test_list_json
    {
        let precomputed = load_precomputed_test_list(list_path, plan)?;
        if let Some(ArchiveSource::Extracted { extracted_dir, .. }) = archive {
            validate_precomputed_list_against_archive(&precomputed, extracted_dir)?;
        }
        write_debug_evidence(
            debug_evidence_dir,
            kind,
            "list.json",
            &precomputed.raw_bytes,
        )?;
        let listing = precomputed.listing.clone();
        // When `nextest list` is skipped, `nextest run` performs the archive
        // extraction itself when `archive` is `ArchiveSource::Extract`.
        (listing, Some(precomputed), archive)
    } else {
        let list_output = runner(
            list_command_with_archive(
                kind,
                plan.package_scope,
                plan.feature_selection,
                &selector,
                cargo_args,
                archive,
            ),
            false,
            &[],
        )?;
        require_success(&list_output, "test list", &context)?;
        write_debug_evidence(debug_evidence_dir, kind, "list.json", &list_output.stdout)?;
        let list_json = utf8(&list_output.stdout, "test-list")?;
        let listing = parse_test_list(&list_json)?;
        (listing, None, archive.map(ArchiveSource::into_reused))
    };

    let mut weighted_config_guard: Option<TempDirGuard> = None;
    let mut weighted_config_path: Option<PathBuf> = None;
    let mut effective_partition = partition;
    let mut skip_empty_weighted_shard = false;

    if let Some(spec) = partition {
        if spec.strategy == PartitionStrategy::Weighted {
            if let Some(weights) = ShardWeights::load_optional(shard_weights) {
                let assigned = plan_weighted_shard(&listing, spec, Some(&weights));
                if assigned.is_empty() {
                    skip_empty_weighted_shard = true;
                } else {
                    let workspace_root = match archive {
                        Some(
                            ArchiveSource::Extract { workspace_root, .. }
                            | ArchiveSource::Extracted { workspace_root, .. },
                        ) => workspace_root.to_path_buf(),
                        None => {
                            std::env::current_dir().map_err(io_error("resolve workspace root"))?
                        }
                    };
                    let guard = TempDirGuard::create("pqvcs-weighted-shard-config")?;
                    let config_path = guard.path().join("nextest-weighted-shard.toml");
                    write_weighted_nextest_config(
                        &config_path,
                        &workspace_root,
                        ci_profile,
                        &assigned,
                    )?;
                    weighted_config_path = Some(config_path);
                    weighted_config_guard = Some(guard);
                    effective_partition = None;
                }
            } else {
                // Cleanly degrade to deterministic hash partitioning when timing
                // weights are absent, unreadable, malformed, or empty.
                effective_partition = Some(PartitionSpec {
                    strategy: PartitionStrategy::Hash,
                    index: spec.index,
                    total: spec.total,
                });
            }
        }
    }

    let (exit_success, exit_status, diagnostic, events) = if skip_empty_weighted_shard {
        (
            true,
            "exit status: 0".to_owned(),
            String::new(),
            ExecutionEvents {
                outcomes: Vec::new(),
                started_test_ids: BTreeSet::new(),
            },
        )
    } else {
        let config_override = weighted_config_path
            .as_deref()
            .map(|path| (path, WEIGHTED_SHARD_PROFILE_NAME));
        let run_output = runner(
            run_command_with_config_override(
                kind,
                plan.package_scope,
                plan.feature_selection,
                &selector,
                cargo_args,
                ci_profile,
                run_archive,
                effective_partition,
                config_override,
            ),
            true,
            lane_run_env(kind, ci_profile),
        )?;
        drop(weighted_config_guard);
        if let (Some(precomputed), Some(ArchiveSource::Extract { extract_to, .. })) =
            (precomputed_for_post_check.as_ref(), archive)
        {
            validate_precomputed_list_against_archive(precomputed, extract_to)?;
        }
        let status: ExitStatus = run_output.status;
        let exit_success = status.success();
        let exit_status = status.to_string();
        let diagnostic = output_diagnostic(&run_output);
        write_debug_evidence(
            debug_evidence_dir,
            kind,
            "execution.jsonl",
            &run_output.stdout,
        )?;
        let run_json = utf8(&run_output.stdout, "execution")?;
        let events = parse_execution_events(&run_json)?;
        (exit_success, exit_status, diagnostic, events)
    };

    if precomputed_for_post_check.is_some() {
        verify_outcomes_in_precomputed_listing(kind, &listing, &events)?;
    }
    Ok(RecordedLaneEvidence {
        kind,
        selector,
        partition,
        exit_success,
        exit_status,
        diagnostic,
        listing,
        events,
    })
}

fn execute_run(
    plan: &RunPlan,
    cargo_args: &[String],
    ci_profile: bool,
    debug_evidence_dir: Option<&Path>,
    runner: &mut CargoRunner<'_>,
) -> Result<ExecutedRun, AdapterError> {
    let recorded = execute_lane_raw(
        plan,
        cargo_args,
        ci_profile,
        None,
        None,
        None,
        None,
        debug_evidence_dir,
        runner,
    )?;
    let outcomes = complete_ignored_outcomes(&recorded.listing, recorded.events);
    Ok(ExecutedRun {
        kind: recorded.kind,
        selector: recorded.selector,
        listing: recorded.listing,
        outcomes,
        exit_success: recorded.exit_success,
        exit_status: recorded.exit_status,
        diagnostic: recorded.diagnostic,
    })
}

fn lane_evidence_filename(lane: RunKind, partition: Option<PartitionSpec>) -> String {
    match partition {
        Some(spec) => format!("{}-shard-{}-of-{}.json", lane.id(), spec.index, spec.total),
        None => format!("{}.json", lane.id()),
    }
}

fn serialize_lane_evidence(recorded: &RecordedLaneEvidence) -> Result<Vec<u8>, AdapterError> {
    let partition_json = match recorded.partition {
        Some(spec) => json!({
            "strategy": spec.strategy.as_str(),
            "index": spec.index,
            "total": spec.total,
        }),
        None => Value::Null,
    };
    let listed_tests: Vec<Value> = recorded
        .listing
        .iter()
        .map(|item| {
            json!({
                "test_id": item.test_id,
                "ignored": item.ignored,
            })
        })
        .collect();
    let outcomes: Vec<Value> = recorded
        .events
        .outcomes
        .iter()
        .map(|item| {
            json!({
                "test_id": item.test_id,
                "status": item.status.id(),
            })
        })
        .collect();
    let started_test_ids: Vec<&str> = recorded
        .events
        .started_test_ids
        .iter()
        .map(String::as_str)
        .collect();
    let payload = json!({
        "schema_version": LANE_EVIDENCE_SCHEMA_VERSION,
        "run": recorded.kind.id(),
        "selector": recorded.selector,
        "partition": partition_json,
        "exit_success": recorded.exit_success,
        "exit_status": recorded.exit_status,
        "diagnostic": recorded.diagnostic,
        "listed_tests": listed_tests,
        "outcomes": outcomes,
        "started_test_ids": started_test_ids,
    });
    serde_json::to_vec_pretty(&payload)
        .map_err(|error| evidence_error("lane-evidence", error.to_string()))
}

fn parse_outcome_status(raw: &str) -> Result<OutcomeStatus, AdapterError> {
    match raw {
        "passed" => Ok(OutcomeStatus::Passed),
        "failed" => Ok(OutcomeStatus::Failed),
        "skipped" => Ok(OutcomeStatus::Skipped),
        _ => Err(evidence_error(
            "lane-evidence",
            format!("unknown outcome status {raw:?}"),
        )),
    }
}

fn parse_lane_evidence(input: &str, path: &Path) -> Result<RecordedLaneEvidence, AdapterError> {
    let label = path.display();
    let value: Value = serde_json::from_str(input)
        .map_err(|error| evidence_error("lane-evidence", format!("{label}: {error}")))?;
    let schema = value
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            evidence_error("lane-evidence", format!("{label}: missing schema_version"))
        })?;
    if schema != LANE_EVIDENCE_SCHEMA_VERSION {
        return Err(evidence_error(
            "lane-evidence",
            format!("{label}: unsupported schema_version {schema:?}"),
        ));
    }
    let run_id = value
        .get("run")
        .and_then(Value::as_str)
        .ok_or_else(|| evidence_error("lane-evidence", format!("{label}: missing run")))?;
    let kind = match run_id {
        "default-workspace" => RunKind::DefaultWorkspace,
        "no-default-backend" => RunKind::NoDefaultBackend,
        "fault-injection" => RunKind::FaultInjection,
        "production-refusals" => RunKind::ProductionRefusals,
        _ => {
            return Err(evidence_error(
                "lane-evidence",
                format!("{label}: unknown run {run_id:?}"),
            ));
        }
    };
    let selector = value
        .get("selector")
        .and_then(Value::as_str)
        .ok_or_else(|| evidence_error("lane-evidence", format!("{label}: missing selector")))?
        .to_owned();
    let partition = match value.get("partition") {
        None | Some(Value::Null) => None,
        Some(Value::Object(obj)) => {
            let strategy = match obj.get("strategy") {
                None | Some(Value::Null) => PartitionStrategy::Count,
                Some(Value::String(raw)) => PartitionStrategy::parse(raw).ok_or_else(|| {
                    evidence_error(
                        "lane-evidence",
                        format!("{label}: invalid partition.strategy {raw:?}"),
                    )
                })?,
                Some(_) => {
                    return Err(evidence_error(
                        "lane-evidence",
                        format!("{label}: invalid partition.strategy"),
                    ));
                }
            };
            let index = obj
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| {
                    evidence_error("lane-evidence", format!("{label}: invalid partition.index"))
                })?;
            let total = obj
                .get("total")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| {
                    evidence_error("lane-evidence", format!("{label}: invalid partition.total"))
                })?;
            if total == 0 || index == 0 || index > total {
                return Err(evidence_error(
                    "lane-evidence",
                    format!("{label}: invalid partition range {index}/{total}"),
                ));
            }
            Some(PartitionSpec {
                strategy,
                index,
                total,
            })
        }
        Some(_) => {
            return Err(evidence_error(
                "lane-evidence",
                format!("{label}: partition must be null or object"),
            ));
        }
    };
    let exit_success = value
        .get("exit_success")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: missing boolean exit_success"),
            )
        })?;
    let exit_status = value
        .get("exit_status")
        .and_then(Value::as_str)
        .ok_or_else(|| evidence_error("lane-evidence", format!("{label}: missing exit_status")))?
        .to_owned();
    let diagnostic = value
        .get("diagnostic")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let listed_array = value
        .get("listed_tests")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: missing listed_tests array"),
            )
        })?;
    let mut listing = Vec::with_capacity(listed_array.len());
    for entry in listed_array {
        let test_id = entry
            .get("test_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                evidence_error(
                    "lane-evidence",
                    format!("{label}: listed_tests entry lacks test_id"),
                )
            })?
            .to_owned();
        let ignored = entry
            .get("ignored")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                evidence_error(
                    "lane-evidence",
                    format!("{label}: listed_tests entry lacks boolean ignored"),
                )
            })?;
        listing.push(OwnedListedTest { test_id, ignored });
    }

    let outcomes_array = value
        .get("outcomes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            evidence_error("lane-evidence", format!("{label}: missing outcomes array"))
        })?;
    let mut outcomes = Vec::with_capacity(outcomes_array.len());
    for entry in outcomes_array {
        let test_id = entry
            .get("test_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                evidence_error(
                    "lane-evidence",
                    format!("{label}: outcomes entry lacks test_id"),
                )
            })?
            .to_owned();
        let status_raw = entry.get("status").and_then(Value::as_str).ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: outcomes entry lacks status"),
            )
        })?;
        outcomes.push(OwnedOutcome {
            test_id,
            status: parse_outcome_status(status_raw)?,
        });
    }

    let started_array = value
        .get("started_test_ids")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: missing started_test_ids array"),
            )
        })?;
    let mut started_test_ids = BTreeSet::new();
    for entry in started_array {
        let test_id = entry.as_str().ok_or_else(|| {
            evidence_error(
                "lane-evidence",
                format!("{label}: started_test_ids entry must be string"),
            )
        })?;
        started_test_ids.insert(test_id.to_owned());
    }

    Ok(RecordedLaneEvidence {
        kind,
        selector,
        partition,
        exit_success,
        exit_status,
        diagnostic,
        listing,
        events: ExecutionEvents {
            outcomes,
            started_test_ids,
        },
    })
}

fn collect_evidence_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), AdapterError> {
    let entries = fs::read_dir(dir).map_err(io_error("read feature-qualification evidence dir"))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io_error("read feature-qualification evidence entry"))?;
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_evidence_files(&path, out)?;
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
            out.push(path);
        }
    }
    Ok(())
}

fn evaluate_executed_runs(
    owned_evidence: &[ExecutedRun],
) -> Result<QualificationVerification, AdapterError> {
    let qualification = m4_feature_qualification()
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;
    compile_qualification(QUALIFICATION_SCHEMA_VERSION, &feature_qualification_plan())
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;

    let mut evidence = Vec::new();
    let mut listings = Vec::new();
    let mut outcomes = Vec::new();
    for run in owned_evidence {
        listings.push(
            run.listing
                .iter()
                .map(|test| ListedTest {
                    test_id: test.test_id.as_str(),
                    ignored: test.ignored,
                })
                .collect::<Vec<_>>(),
        );
        outcomes.push(
            run.outcomes
                .iter()
                .map(|test| TestOutcome {
                    test_id: test.test_id.as_str(),
                    status: test.status,
                })
                .collect::<Vec<_>>(),
        );
    }
    for ((run, listed), outcome) in owned_evidence
        .iter()
        .zip(listings.iter())
        .zip(outcomes.iter())
    {
        evidence.push(RunEvidence {
            run: run.kind,
            selector: run.selector.as_str(),
            listed_tests: listed,
            outcomes: outcome,
        });
    }

    let verification = qualification
        .evaluate_execution(QUALIFICATION_EXECUTION_SCHEMA_VERSION, &evidence)
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;
    for run in owned_evidence {
        if !run.exit_success {
            return Err(AdapterError::CommandFailed {
                phase: "test run",
                context: format!("{} selector {}", run.kind.id(), run.selector),
                status: run.exit_status.clone(),
                diagnostic: run.diagnostic.clone(),
            });
        }
    }
    Ok(verification)
}

/// List, execute and compare the exact release feature-qualification matrix
/// directly on the workspace build.
///
/// `cargo_args` are forwarded to every `nextest list` and `nextest run`
/// invocation. They must be empty or exactly `--config build.rustc-wrapper=''`,
/// so callers cannot replace the adapter's planned package or feature
/// selection. A failing test is still parsed as outcome evidence first;
/// promotion is refused by the sans-I/O comparator before the nonzero runner
/// status is reported.
pub fn verify_execution(cargo_args: &[String]) -> Result<QualificationVerification, AdapterError> {
    verify_execution_with_runner(cargo_args, ci_profile_enabled(), &mut run_cargo)
}

/// Execute a single qualification lane (optionally from a prebuilt or
/// already-extracted nextest archive, precomputed test list JSON, and/or
/// partition) and write its machine-readable evidence JSON to
/// `evidence_dir`.
#[allow(clippy::too_many_arguments)]
pub fn write_lane_evidence(
    lane: RunKind,
    archive_file: Option<&Path>,
    extract_to: Option<&Path>,
    extracted_archive_dir: Option<&Path>,
    test_list_json: Option<&Path>,
    partition: Option<PartitionSpec>,
    shard_weights: Option<&Path>,
    evidence_dir: &Path,
    cargo_args: &[String],
) -> Result<LaneEvidenceSummary, AdapterError> {
    if archive_file.is_some() && extracted_archive_dir.is_some() {
        return Err(AdapterError::InvalidArgs(
            "--archive-file and --extracted-archive-dir are mutually exclusive".to_owned(),
        ));
    }
    if extract_to.is_some() && archive_file.is_none() {
        return Err(AdapterError::InvalidArgs(
            "--extract-to requires --archive-file <path>".to_owned(),
        ));
    }
    let workspace_root = std::env::current_dir().map_err(io_error("resolve workspace root"))?;
    let owned_extract_dir = match (archive_file, extract_to) {
        (Some(_), None) => Some(TempDirGuard::create("pqvcs-nextest-extract")?),
        _ => None,
    };
    let archive = match (archive_file, extract_to, extracted_archive_dir) {
        (Some(archive_file), Some(extract_to), None) => Some(ArchiveSource::Extract {
            archive_file,
            extract_to,
            workspace_root: workspace_root.as_path(),
        }),
        (Some(archive_file), None, None) => Some(ArchiveSource::Extract {
            archive_file,
            extract_to: owned_extract_dir
                .as_ref()
                .expect("temporary extraction directory created")
                .path(),
            workspace_root: workspace_root.as_path(),
        }),
        (None, None, Some(extracted_dir)) => Some(ArchiveSource::Extracted {
            extracted_dir,
            workspace_root: workspace_root.as_path(),
        }),
        (None, None, None) => None,
        _ => unreachable!("invalid archive flag combinations rejected above"),
    };
    let archive_based = archive.is_some();
    let mut runner = |args: Vec<OsString>, libtest_json: bool, extra_env: &[(&str, &str)]| {
        if nextest_program(archive_based, &args) == "cargo-nextest" {
            run_cargo_nextest(args, libtest_json, extra_env)
        } else {
            run_cargo(args, libtest_json, extra_env)
        }
    };
    write_lane_evidence_with_runner_and_weights(
        lane,
        archive,
        test_list_json,
        partition,
        shard_weights,
        evidence_dir,
        cargo_args,
        ci_profile_enabled(),
        &mut runner,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn write_lane_evidence_with_runner(
    lane: RunKind,
    archive: Option<ArchiveSource<'_>>,
    test_list_json: Option<&Path>,
    partition: Option<PartitionSpec>,
    evidence_dir: &Path,
    cargo_args: &[String],
    ci_profile: bool,
    runner: &mut CargoRunner<'_>,
) -> Result<LaneEvidenceSummary, AdapterError> {
    write_lane_evidence_with_runner_and_weights(
        lane,
        archive,
        test_list_json,
        partition,
        None,
        evidence_dir,
        cargo_args,
        ci_profile,
        runner,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_lane_evidence_with_runner_and_weights(
    lane: RunKind,
    archive: Option<ArchiveSource<'_>>,
    test_list_json: Option<&Path>,
    partition: Option<PartitionSpec>,
    shard_weights: Option<&Path>,
    evidence_dir: &Path,
    cargo_args: &[String],
    ci_profile: bool,
    runner: &mut CargoRunner<'_>,
) -> Result<LaneEvidenceSummary, AdapterError> {
    validate_cargo_args(cargo_args)?;
    if archive.is_some()
        && !matches!(
            lane,
            RunKind::DefaultWorkspace | RunKind::ProductionRefusals
        )
    {
        return Err(AdapterError::InvalidArgs(format!(
            "--archive-file and --extracted-archive-dir are only supported for default-workspace and production-refusals, not {}",
            lane.id()
        )));
    }
    if archive.is_some() && !cargo_args.is_empty() {
        return Err(AdapterError::InvalidArgs(
            "--archive-file and --extracted-archive-dir cannot be combined with Cargo --config overrides".to_owned(),
        ));
    }
    if partition.is_some() && lane != RunKind::DefaultWorkspace {
        return Err(AdapterError::InvalidArgs(format!(
            "--partition is only supported for default-workspace, not {}",
            lane.id()
        )));
    }
    if shard_weights.is_some()
        && !matches!(
            partition,
            Some(PartitionSpec {
                strategy: PartitionStrategy::Weighted,
                ..
            })
        )
    {
        return Err(AdapterError::InvalidArgs(
            "--shard-weights requires --partition weighted:<k>/<n>".to_owned(),
        ));
    }

    let qualification = m4_feature_qualification()
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;
    let plan = qualification.plan(lane).ok_or_else(|| {
        evidence_error(
            "qualification",
            format!("missing canonical plan {}", lane.id()),
        )
    })?;
    let debug_evidence_dir =
        std::env::var_os("PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR").map(PathBuf::from);
    let recorded = execute_lane_raw(
        plan,
        cargo_args,
        ci_profile,
        archive,
        test_list_json,
        partition,
        shard_weights,
        debug_evidence_dir.as_deref(),
        runner,
    )?;

    fs::create_dir_all(evidence_dir)
        .map_err(io_error("create feature-qualification evidence directory"))?;
    let output_path = evidence_dir.join(lane_evidence_filename(lane, partition));
    let bytes = serialize_lane_evidence(&recorded)?;
    fs::write(&output_path, bytes)
        .map_err(io_error("write feature-qualification lane evidence"))?;

    if !recorded.exit_success {
        let context = match partition {
            Some(spec) => format!(
                "{} ({}) selector {}",
                recorded.kind.id(),
                spec.as_arg(),
                recorded.selector
            ),
            None => format!("{} selector {}", recorded.kind.id(), recorded.selector),
        };
        return Err(AdapterError::CommandFailed {
            phase: "test run",
            context,
            status: recorded.exit_status,
            diagnostic: recorded.diagnostic,
        });
    }

    Ok(LaneEvidenceSummary {
        lane,
        partition,
        listed_tests: recorded.listing.len(),
        outcomes: recorded.events.outcomes.len(),
        output_path,
    })
}

/// Load and merge serialized lane/shard evidence files from `evidence_dir` and
/// evaluate the complete four-lane matrix via `m4_feature_qualification().evaluate_execution`.
pub fn verify_evidence_dir(evidence_dir: &Path) -> Result<QualificationVerification, AdapterError> {
    let mut files = Vec::new();
    collect_evidence_files(evidence_dir, &mut files)?;
    if files.is_empty() {
        return Err(evidence_error(
            "evidence-dir",
            format!("no JSON evidence files found in {}", evidence_dir.display()),
        ));
    }

    let mut grouped: BTreeMap<RunKind, Vec<RecordedLaneEvidence>> = BTreeMap::new();
    for path in files {
        let content =
            fs::read_to_string(&path).map_err(io_error("read feature-qualification evidence"))?;
        let record = parse_lane_evidence(&content, &path)?;
        grouped.entry(record.kind).or_default().push(record);
    }

    let mut merged_runs = Vec::new();
    for (kind, mut records) in grouped {
        let any_partitioned = records.iter().any(|record| record.partition.is_some());
        let all_partitioned = records.iter().all(|record| record.partition.is_some());
        if any_partitioned && !all_partitioned {
            return Err(evidence_error(
                "partition",
                format!("{} mixes sharded and unsharded evidence files", kind.id()),
            ));
        }

        if !any_partitioned {
            if records.len() > 1 {
                return Err(evidence_error(
                    "lane-evidence",
                    format!(
                        "{} has {} duplicate unsharded evidence files",
                        kind.id(),
                        records.len()
                    ),
                ));
            }
            let record = records.pop().expect("non-empty group");
            let outcomes = complete_ignored_outcomes(&record.listing, record.events);
            merged_runs.push(ExecutedRun {
                kind: record.kind,
                selector: record.selector,
                listing: record.listing,
                outcomes,
                exit_success: record.exit_success,
                exit_status: record.exit_status,
                diagnostic: record.diagnostic,
            });
            continue;
        }

        if kind != RunKind::DefaultWorkspace {
            return Err(evidence_error(
                "partition",
                format!(
                    "only default-workspace supports sharded evidence, got {}",
                    kind.id()
                ),
            ));
        }

        let first_spec = records[0].partition.expect("partitioned");
        let expected_strategy = first_spec.strategy;
        let expected_total = first_spec.total;
        let mut by_index: BTreeMap<u32, RecordedLaneEvidence> = BTreeMap::new();
        for record in records {
            let spec = record.partition.expect("partitioned");
            if spec.strategy != expected_strategy {
                return Err(evidence_error(
                    "partition",
                    format!(
                        "{} shard strategy mismatch: expected {}, got {}",
                        kind.id(),
                        expected_strategy.as_str(),
                        spec.strategy.as_str()
                    ),
                ));
            }
            if spec.total != expected_total {
                return Err(evidence_error(
                    "partition",
                    format!(
                        "{} shard total mismatch: expected {}, got {}",
                        kind.id(),
                        expected_total,
                        spec.total
                    ),
                ));
            }
            if by_index.insert(spec.index, record).is_some() {
                return Err(evidence_error(
                    "partition",
                    format!(
                        "{} duplicate shard {} of {}",
                        kind.id(),
                        spec.index,
                        expected_total
                    ),
                ));
            }
        }
        for expected_index in 1..=expected_total {
            if !by_index.contains_key(&expected_index) {
                return Err(evidence_error(
                    "partition",
                    format!(
                        "{} missing shard {} of {}",
                        kind.id(),
                        expected_index,
                        expected_total
                    ),
                ));
            }
        }

        let mut ordered_shards = by_index.into_values();
        let first = ordered_shards.next().expect("at least one shard");
        let selector = first.selector;
        let listing = first.listing;
        let ignored_listed_ids: BTreeSet<&str> = listing
            .iter()
            .filter(|listed| listed.ignored)
            .map(|listed| listed.test_id.as_str())
            .collect();
        let mut merged_outcomes = Vec::new();
        let mut merged_started = BTreeSet::new();
        let mut seen_ignored_skips: BTreeSet<String> = BTreeSet::new();
        let mut first_failure: Option<(String, String)> = None;

        let mut ingest_shard = |shard_events: ExecutionEvents,
                                exit_success: bool,
                                exit_status: String,
                                diagnostic: String| {
            // Under `--partition count:<k>/<n> --run-ignored default`, nextest
            // emits `ignored` (Skipped) events for compile-time `#[ignore]`
            // tests on every shard rather than partitioning them. Collapse at
            // most one `Skipped` per shard for listed compile-time ignored
            // tests across shards, while never deduplicating executable
            // (`Passed`/`Failed`) outcomes, non-ignored `Skipped` outcomes, or
            // duplicate `Skipped` outcomes within the same shard.
            let mut shard_ignored_skips: BTreeSet<String> = BTreeSet::new();
            for outcome in shard_events.outcomes {
                if outcome.status == OutcomeStatus::Skipped
                    && ignored_listed_ids.contains(outcome.test_id.as_str())
                {
                    let first_in_shard = shard_ignored_skips.insert(outcome.test_id.clone());
                    if !first_in_shard || seen_ignored_skips.insert(outcome.test_id.clone()) {
                        merged_outcomes.push(outcome);
                    }
                } else {
                    merged_outcomes.push(outcome);
                }
            }
            merged_started.extend(shard_events.started_test_ids);
            if !exit_success && first_failure.is_none() {
                first_failure = Some((exit_status, diagnostic));
            }
        };

        ingest_shard(
            first.events,
            first.exit_success,
            first.exit_status,
            first.diagnostic,
        );

        for shard in ordered_shards {
            if shard.selector != selector {
                return Err(evidence_error(
                    "partition",
                    format!(
                        "{} selector mismatch across shards: {:?} vs {:?}",
                        kind.id(),
                        selector,
                        shard.selector
                    ),
                ));
            }
            if shard.listing != listing {
                return Err(evidence_error(
                    "partition",
                    format!("{} listed_tests mismatch across shards", kind.id()),
                ));
            }
            ingest_shard(
                shard.events,
                shard.exit_success,
                shard.exit_status,
                shard.diagnostic,
            );
        }

        let outcomes = complete_ignored_outcomes(
            &listing,
            ExecutionEvents {
                outcomes: merged_outcomes,
                started_test_ids: merged_started,
            },
        );
        let (exit_success, exit_status, diagnostic) = match first_failure {
            None => (true, "exit status: 0".to_owned(), String::new()),
            Some((status, diagnostic)) => (false, status, diagnostic),
        };
        merged_runs.push(ExecutedRun {
            kind,
            selector,
            listing,
            outcomes,
            exit_success,
            exit_status,
            diagnostic,
        });
    }

    evaluate_executed_runs(&merged_runs)
}

/// Parse CLI arguments and execute the requested adapter mode.
pub fn run_cli(args: &[String]) -> Result<CliOutcome, AdapterError> {
    match parse_cli_args(args)? {
        CliCommand::VerifyAll { cargo_args } => {
            verify_execution(&cargo_args).map(CliOutcome::Verified)
        }
        CliCommand::WriteLaneEvidence {
            lane,
            archive_file,
            extract_to,
            extracted_archive_dir,
            test_list_json,
            partition,
            shard_weights,
            evidence_dir,
            cargo_args,
        } => write_lane_evidence(
            lane,
            archive_file.as_deref(),
            extract_to.as_deref(),
            extracted_archive_dir.as_deref(),
            test_list_json.as_deref(),
            partition,
            shard_weights.as_deref(),
            &evidence_dir,
            &cargo_args,
        )
        .map(CliOutcome::LaneRecorded),
        CliCommand::VerifyEvidenceDir { evidence_dir } => {
            verify_evidence_dir(&evidence_dir).map(CliOutcome::Verified)
        }
    }
}

fn verify_execution_with_runner(
    cargo_args: &[String],
    ci_profile: bool,
    runner: &mut CargoRunner<'_>,
) -> Result<QualificationVerification, AdapterError> {
    validate_cargo_args(cargo_args)?;
    let qualification = m4_feature_qualification()
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;
    compile_qualification(QUALIFICATION_SCHEMA_VERSION, &feature_qualification_plan())
        .map_err(|error| AdapterError::Qualification(error.to_string()))?;

    let debug_evidence_dir =
        std::env::var_os("PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR").map(PathBuf::from);
    let mut owned_evidence = Vec::new();
    for kind in PHASE_RUN_ORDER {
        let plan = qualification.plan(*kind).ok_or_else(|| {
            evidence_error(
                "qualification",
                format!("missing canonical plan {}", kind.id()),
            )
        })?;
        owned_evidence.push(execute_run(
            plan,
            cargo_args,
            ci_profile,
            debug_evidence_dir.as_deref(),
            runner,
        )?);
    }

    evaluate_executed_runs(&owned_evidence)
}

#[cfg(test)]
mod tests;
