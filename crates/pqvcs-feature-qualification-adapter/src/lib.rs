//! Runner-side feature-qualification evidence adapter (task 6.10).
//!
//! The adapter lists and runs the exact Cargo feature/package selections used
//! by the release check lanes directly on the workspace build, parses
//! nextest's machine-readable output, and submits canonical
//! `package::binary$test` IDs to the sans-I/O comparator in
//! `pqvcs-server-core`. It never treats a zero process status, a substring
//! selector, an ignored test, or E5 inventory evidence as a substitute for an
//! exact listed/outcome match.
//!
//! Compilation phases execute sequentially against Cargo's ambient target
//! directory so each feature selection finishes all `list` and `run` calls
//! before the next feature set compiles, keeping compile-time `CARGO_BIN_EXE`
//! paths stable until every test in that phase finishes.

use std::collections::BTreeSet;
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};

use pqvcs_server_core::feature_qualification::{
    compile_qualification, feature_qualification_plan, m4_feature_qualification, FeatureSelection,
    ListedTest, OutcomeStatus, PackageScope, QualificationVerification, RunEvidence, RunKind,
    RunPlan, TestOutcome, QUALIFICATION_EXECUTION_SCHEMA_VERSION, QUALIFICATION_SCHEMA_VERSION,
};
use serde_json::Value;

const LIBTEST_JSON_ENV: &str = "NEXTEST_EXPERIMENTAL_LIBTEST_JSON";

/// Adapter failure before or during promotion evaluation.
#[derive(Debug)]
pub enum AdapterError {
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

fn os_args(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

fn ci_profile_enabled() -> bool {
    std::env::var_os("CI").is_some_and(|value| !value.is_empty())
}

fn run_cargo(args: Vec<OsString>, libtest_json: bool) -> Result<Output, AdapterError> {
    let mut command = Command::new("cargo");
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if libtest_json {
        command.env(LIBTEST_JSON_ENV, "1");
    }
    command.output().map_err(|source| AdapterError::Spawn {
        program: "cargo",
        source,
    })
}

type CargoRunner<'a> = dyn FnMut(Vec<OsString>, bool) -> Result<Output, AdapterError> + 'a;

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
    String::from_utf8(bytes.to_vec())
        .map_err(|error| evidence_error(stream, format!("not UTF-8: {error}")))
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

/// Parse filtered `cargo nextest list --run-ignored all --message-format json`
/// output.
///
/// Entries whose `filter-match.status` is `matches` are selected. Running the
/// listing in all-ignore mode makes the status mean exact selector membership
/// for both ordinary and compile-time ignored tests; the `ignored` flag then
/// determines whether the match is executable evidence or skipped evidence.
pub fn parse_test_list(input: &str) -> Result<Vec<OwnedListedTest>, AdapterError> {
    let value: Value = serde_json::from_str(input)
        .map_err(|error| evidence_error("test-list", error.to_string()))?;
    let expected_count = value
        .get("test-count")
        .and_then(Value::as_u64)
        .ok_or_else(|| evidence_error("test-list", "missing numeric test-count"))?;
    let suites = value
        .get("rust-suites")
        .and_then(Value::as_object)
        .ok_or_else(|| evidence_error("test-list", "missing rust-suites object"))?;

    let mut tests = Vec::new();
    let mut testcase_entries = 0u64;
    for (binary_id, suite) in suites {
        let package = suite
            .get("package-name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                evidence_error("test-list", format!("suite {binary_id} lacks package-name"))
            })?;
        let binary = suite
            .get("binary-name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                evidence_error("test-list", format!("suite {binary_id} lacks binary-name"))
            })?;
        let testcases = suite
            .get("testcases")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                evidence_error("test-list", format!("suite {binary_id} lacks testcases"))
            })?;
        for (selector, metadata) in testcases {
            testcase_entries = testcase_entries.saturating_add(1);
            let filter_status = metadata
                .get("filter-match")
                .and_then(|entry| entry.get("status"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    evidence_error(
                        "test-list",
                        format!("{binary_id} test {selector} lacks filter-match.status"),
                    )
                })?;
            let ignored = metadata
                .get("ignored")
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    evidence_error(
                        "test-list",
                        format!("{binary_id} test {selector} lacks boolean ignored"),
                    )
                })?;
            if filter_status != "matches" {
                continue;
            }
            tests.push(OwnedListedTest {
                test_id: format!("{package}::{binary}${selector}"),
                ignored,
            });
        }
    }
    if testcase_entries != expected_count {
        return Err(evidence_error(
            "test-list",
            format!("test-count {expected_count} differs from {testcase_entries} testcase entries"),
        ));
    }
    tests.sort_by(|left, right| left.test_id.cmp(&right.test_id));
    Ok(tests)
}

#[derive(Debug)]
struct ExecutionEvents {
    outcomes: Vec<OwnedOutcome>,
    started_test_ids: BTreeSet<String>,
}

fn parse_execution_events(input: &str) -> Result<ExecutionEvents, AdapterError> {
    let mut outcomes = Vec::new();
    let mut started_test_ids = BTreeSet::new();
    for (line_index, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_number = line_index.saturating_add(1);
        let value: Value = serde_json::from_str(line)
            .map_err(|error| evidence_error("execution", format!("line {line_number}: {error}")))?;
        if value.get("type").and_then(Value::as_str) != Some("test") {
            continue;
        }
        let event = value.get("event").and_then(Value::as_str).ok_or_else(|| {
            evidence_error("execution", format!("line {line_number}: missing event"))
        })?;
        let name = value.get("name").and_then(Value::as_str).ok_or_else(|| {
            evidence_error("execution", format!("line {line_number}: missing name"))
        })?;
        if event == "started" {
            started_test_ids.insert(name.to_owned());
            continue;
        }
        let status = match event {
            "ok" => OutcomeStatus::Passed,
            "failed" | "timeout" => OutcomeStatus::Failed,
            "ignored" => OutcomeStatus::Skipped,
            _ => {
                return Err(evidence_error(
                    "execution",
                    format!("line {line_number}: unknown terminal event {event}"),
                ));
            }
        };
        outcomes.push(OwnedOutcome {
            test_id: name.to_owned(),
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

fn package_args(scope: PackageScope) -> Vec<&'static str> {
    match scope {
        PackageScope::Workspace => vec!["--workspace"],
        PackageScope::Packages(packages) => packages
            .iter()
            .flat_map(|package| ["-p", *package])
            .collect(),
    }
}

fn feature_args(selection: FeatureSelection) -> Vec<String> {
    match selection {
        FeatureSelection::Default => Vec::new(),
        FeatureSelection::NoDefault => vec!["--no-default-features".to_owned()],
        FeatureSelection::Enabled(feature) => vec!["--features".to_owned(), feature.to_owned()],
    }
}

fn target_args(kind: RunKind) -> &'static [&'static str] {
    match kind {
        RunKind::NoDefaultBackend => &[
            "--lib",
            "--test",
            "integration",
            "--test",
            "backend_integration",
        ],
        RunKind::FaultInjection => &["--lib", "--test", "fault_integration"],
        RunKind::DefaultWorkspace | RunKind::ProductionRefusals => &[],
    }
}

const PHASE_RUN_ORDER: &[RunKind] = &[
    RunKind::DefaultWorkspace,
    RunKind::ProductionRefusals,
    RunKind::NoDefaultBackend,
    RunKind::FaultInjection,
];

fn list_command(
    kind: RunKind,
    scope: PackageScope,
    features: FeatureSelection,
    selector: &str,
    cargo_args: &[String],
) -> Vec<OsString> {
    let mut args = os_args(&["nextest", "list", "--locked"]);
    args.extend(package_args(scope).into_iter().map(OsString::from));
    args.extend(feature_args(features).into_iter().map(OsString::from));
    args.extend(os_args(target_args(kind)));
    args.extend(cargo_args.iter().map(OsString::from));
    args.extend(os_args(&[
        "--run-ignored",
        "all",
        "-E",
        selector,
        "--message-format",
        "json",
    ]));
    args
}

fn run_command(
    kind: RunKind,
    scope: PackageScope,
    features: FeatureSelection,
    selector: &str,
    cargo_args: &[String],
    ci_profile: bool,
) -> Vec<OsString> {
    let mut args = os_args(&["nextest", "run", "--locked"]);
    if ci_profile {
        args.extend(os_args(&["--profile", "ci"]));
    }
    args.extend(package_args(scope).into_iter().map(OsString::from));
    args.extend(feature_args(features).into_iter().map(OsString::from));
    args.extend(os_args(target_args(kind)));
    args.extend(cargo_args.iter().map(OsString::from));
    args.extend(os_args(&[
        "--run-ignored",
        "default",
        "-E",
        selector,
        "--retries",
        "0",
        "--no-fail-fast",
        "--message-format",
        "libtest-json-plus",
        "--message-format-version",
        "0.1",
    ]));
    args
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
    status: ExitStatus,
    diagnostic: String,
}

fn execute_run(
    plan: &RunPlan,
    cargo_args: &[String],
    ci_profile: bool,
    debug_evidence_dir: Option<&Path>,
    runner: &mut CargoRunner<'_>,
) -> Result<ExecutedRun, AdapterError> {
    let kind = plan.kind;
    let selector = plan.filter_expression();
    let context = format!("{} selector {}", kind.id(), selector);
    let list_output = runner(
        list_command(
            kind,
            plan.package_scope,
            plan.feature_selection,
            &selector,
            cargo_args,
        ),
        false,
    )?;
    require_success(&list_output, "test list", &context)?;
    write_debug_evidence(debug_evidence_dir, kind, "list.json", &list_output.stdout)?;
    let list_json = utf8(&list_output.stdout, "test-list")?;
    let listing = parse_test_list(&list_json)?;

    let run_output = runner(
        run_command(
            kind,
            plan.package_scope,
            plan.feature_selection,
            &selector,
            cargo_args,
            ci_profile,
        ),
        true,
    )?;
    let status: ExitStatus = run_output.status;
    let diagnostic = output_diagnostic(&run_output);
    write_debug_evidence(
        debug_evidence_dir,
        kind,
        "execution.jsonl",
        &run_output.stdout,
    )?;
    let run_json = utf8(&run_output.stdout, "execution")?;
    let events = parse_execution_events(&run_json)?;
    let outcomes = complete_ignored_outcomes(&listing, events);
    Ok(ExecutedRun {
        kind,
        selector,
        listing,
        outcomes,
        status,
        diagnostic,
    })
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

    let mut evidence = Vec::new();
    let mut listings = Vec::new();
    let mut outcomes = Vec::new();
    for run in &owned_evidence {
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
    for run in &owned_evidence {
        if !run.status.success() {
            return Err(AdapterError::CommandFailed {
                phase: "test run",
                context: format!("{} selector {}", run.kind.id(), run.selector),
                status: run.status.to_string(),
                diagnostic: run.diagnostic.clone(),
            });
        }
    }
    Ok(verification)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn list_parser_keeps_only_exact_filter_matches_and_ignored_state() {
        let input = r#"{"test-count":4,"rust-suites":{"pkg":{"package-name":"pqvcs-server-core","binary-name":"pqvcs_server_core","testcases":{"module::selected":{"ignored":false,"filter-match":{"status":"matches"}},"module::ignored":{"ignored":true,"filter-match":{"status":"matches"}},"module::unrelated_ignored":{"ignored":true,"filter-match":{"status":"mismatch","reason":"expression"}},"module::not_selected":{"ignored":false,"filter-match":{"status":"mismatch","reason":"expression"}}}}}}"#;
        let parsed = parse_test_list(input).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed[0].test_id,
            "pqvcs-server-core::pqvcs_server_core$module::ignored"
        );
        assert!(parsed[0].ignored);
        assert_eq!(
            parsed[1].test_id,
            "pqvcs-server-core::pqvcs_server_core$module::selected"
        );
        assert!(!parsed[1].ignored);
        assert!(!parsed
            .iter()
            .any(|test| test.test_id.ends_with("unrelated_ignored")));
    }

    #[test]
    fn list_parser_refuses_count_mismatch_and_missing_filter_metadata() {
        let missing_filter = r#"{"test-count":1,"rust-suites":{"pkg":{"package-name":"pkg","binary-name":"bin","testcases":{"a::b":{"ignored":false}}}}}"#;
        assert!(parse_test_list(missing_filter).is_err());
        let wrong_count = r#"{"test-count":2,"rust-suites":{"pkg":{"package-name":"pkg","binary-name":"bin","testcases":{"a::b":{"ignored":false,"filter-match":{"status":"matches"}}}}}"#;
        assert!(parse_test_list(wrong_count).is_err());
    }

    #[test]
    fn execution_parser_accepts_canonical_ids_and_terminal_states() {
        let input = concat!(
            "{\"type\":\"suite\",\"event\":\"started\",\"test_count\":2}\n",
            "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pkg::bin$a::one\"}\n",
            "{\"type\":\"test\",\"event\":\"ok\",\"name\":\"pkg::bin$a::one\"}\n",
            "{\"type\":\"test\",\"event\":\"failed\",\"name\":\"pkg::bin$a::two\"}\n",
            "{\"type\":\"test\",\"event\":\"ignored\",\"name\":\"pkg::bin$a::three\"}\n"
        );
        let parsed = parse_execution_results(input).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].test_id, "pkg::bin$a::one");
        assert_eq!(parsed[0].status, OutcomeStatus::Passed);
        assert_eq!(parsed[1].test_id, "pkg::bin$a::three");
        assert_eq!(parsed[1].status, OutcomeStatus::Skipped);
        assert_eq!(parsed[2].status, OutcomeStatus::Failed);
    }

    #[test]
    fn execution_parser_refuses_unknown_terminal_events() {
        let input = "{\"type\":\"test\",\"event\":\"cancelled\",\"name\":\"pkg::bin$a::one\"}\n";
        assert!(parse_execution_results(input).is_err());
    }

    #[test]
    fn ignored_started_without_terminal_gets_exactly_one_skipped_outcome() {
        let listing = vec![
            OwnedListedTest {
                test_id: "pkg::bin$a::ignored".to_owned(),
                ignored: true,
            },
            OwnedListedTest {
                test_id: "pkg::bin$a::selected".to_owned(),
                ignored: false,
            },
        ];
        let input = concat!(
            "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pkg::bin$a::ignored\"}\n",
            "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pkg::bin$a::selected\"}\n",
            "{\"type\":\"test\",\"event\":\"ok\",\"name\":\"pkg::bin$a::selected\"}\n",
            "{\"type\":\"test\",\"event\":\"ignored\",\"name\":\"pkg::bin$a::unrelated_ignored\"}\n"
        );
        let outcomes = complete_ignored_outcomes(&listing, parse_execution_events(input).unwrap());
        assert_eq!(outcomes.len(), 2);
        assert!(!outcomes
            .iter()
            .any(|outcome| outcome.test_id == "pkg::bin$a::unrelated_ignored"));
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| outcome.test_id == "pkg::bin$a::ignored")
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .find(|outcome| outcome.test_id == "pkg::bin$a::ignored")
                .map(|outcome| outcome.status),
            Some(OutcomeStatus::Skipped)
        );
        assert_eq!(
            outcomes
                .iter()
                .find(|outcome| outcome.test_id == "pkg::bin$a::selected")
                .map(|outcome| outcome.status),
            Some(OutcomeStatus::Passed)
        );
    }

    #[test]
    fn ignored_terminal_outcome_is_not_duplicated() {
        let listing = vec![OwnedListedTest {
            test_id: "pkg::bin$a::ignored".to_owned(),
            ignored: true,
        }];
        let input = concat!(
            "{\"type\":\"test\",\"event\":\"started\",\"name\":\"pkg::bin$a::ignored\"}\n",
            "{\"type\":\"test\",\"event\":\"ignored\",\"name\":\"pkg::bin$a::ignored\"}\n"
        );
        let outcomes = complete_ignored_outcomes(&listing, parse_execution_events(input).unwrap());
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].status, OutcomeStatus::Skipped);
    }

    #[test]
    fn cargo_args_accept_only_the_rustc_wrapper_override() {
        assert!(validate_cargo_args(&[]).is_ok());
        assert!(
            validate_cargo_args(&["--config".to_owned(), RUSTC_WRAPPER_OVERRIDE.to_owned(),])
                .is_ok()
        );
        for args in [
            vec!["--config=build.rustc-wrapper=''".to_owned()],
            vec!["--target-dir".to_owned(), "other".to_owned()],
            vec![
                "--config".to_owned(),
                RUSTC_WRAPPER_OVERRIDE.to_owned(),
                "--offline".to_owned(),
            ],
        ] {
            assert!(matches!(
                validate_cargo_args(&args),
                Err(AdapterError::UnsupportedCargoArgs)
            ));
        }
    }

    #[test]
    fn command_failure_display_includes_selector_and_diagnostic() {
        let error = AdapterError::CommandFailed {
            phase: "test run",
            context: "default-workspace selector default()".to_owned(),
            status: "exit status: 1".to_owned(),
            diagnostic: "stderr:\narchive missing".to_owned(),
        };
        let rendered = error.to_string();
        assert!(rendered.contains("default-workspace selector default()"));
        assert!(rendered.contains("archive missing"));
    }

    #[test]
    fn direct_commands_pin_flags_ignore_modes_and_ci_profile() {
        let cargo_args = vec!["--config".to_owned(), RUSTC_WRAPPER_OVERRIDE.to_owned()];
        let selector = "default()";

        let list = list_command(
            RunKind::DefaultWorkspace,
            PackageScope::Workspace,
            FeatureSelection::Default,
            selector,
            &cargo_args,
        );
        assert_eq!(list[0], "nextest");
        assert_eq!(list[1], "list");
        assert!(list.iter().any(|arg| arg == "--locked"));
        assert!(list.iter().any(|arg| arg == "--workspace"));
        assert!(!list.iter().any(|arg| arg == "--lib"));
        assert!(!list.iter().any(|arg| arg == "--test"));
        assert!(!list.iter().any(|arg| arg == "--target-dir"));
        assert!(!list.iter().any(|arg| arg == "--archive-file"));
        assert!(!list.iter().any(|arg| arg == "--extract-to"));
        assert!(!list.iter().any(|arg| arg == "--profile"));
        assert!(list
            .windows(2)
            .any(|window| window[0] == "--config" && window[1] == RUSTC_WRAPPER_OVERRIDE));
        assert!(list
            .windows(2)
            .any(|window| window[0] == "--run-ignored" && window[1] == "all"));

        let run_local = run_command(
            RunKind::DefaultWorkspace,
            PackageScope::Workspace,
            FeatureSelection::Default,
            selector,
            &cargo_args,
            false,
        );
        assert_eq!(run_local[0], "nextest");
        assert_eq!(run_local[1], "run");
        assert!(run_local.iter().any(|arg| arg == "--locked"));
        assert!(run_local.iter().any(|arg| arg == "--workspace"));
        assert!(!run_local.iter().any(|arg| arg == "--lib"));
        assert!(!run_local.iter().any(|arg| arg == "--test"));
        assert!(!run_local.iter().any(|arg| arg == "--target-dir"));
        assert!(!run_local.iter().any(|arg| arg == "--archive-file"));
        assert!(!run_local.iter().any(|arg| arg == "--extract-to"));
        assert!(!run_local.iter().any(|arg| arg == "--profile"));
        assert!(run_local
            .windows(2)
            .any(|window| window[0] == "--config" && window[1] == RUSTC_WRAPPER_OVERRIDE));
        assert!(run_local
            .windows(2)
            .any(|window| window[0] == "--run-ignored" && window[1] == "default"));
        assert!(run_local
            .windows(2)
            .any(|window| window[0] == "--retries" && window[1] == "0"));
        assert!(run_local.iter().any(|arg| arg == "--no-fail-fast"));

        let run_ci = run_command(
            RunKind::DefaultWorkspace,
            PackageScope::Workspace,
            FeatureSelection::Default,
            selector,
            &cargo_args,
            true,
        );
        assert!(run_ci
            .windows(2)
            .any(|window| window[0] == "--profile" && window[1] == "ci"));
    }

    fn selector_tests(selector: &str) -> Vec<&'static str> {
        use pqvcs_server_core::feature_qualification::{
            production_refusal_selector, DEFAULT_SELECTOR, FAULT_INJECTION_SELECTOR,
            NO_DEFAULT_BACKEND_SELECTOR, PRODUCTION_REFUSAL_TESTS,
        };

        if selector == DEFAULT_SELECTOR {
            vec!["pqvcs-server-core::pqvcs_server_core$feature_qualification_adapter_tests::default_selected"]
        } else if selector == NO_DEFAULT_BACKEND_SELECTOR {
            vec!["pqvcs-kernel::pqvcs_kernel$backend_tests::selected"]
        } else if selector == FAULT_INJECTION_SELECTOR {
            vec!["pqvcs-cli::integration$prop_checkout_safety::selected"]
        } else if selector == production_refusal_selector() {
            PRODUCTION_REFUSAL_TESTS
                .iter()
                .map(|test| test.test_id)
                .collect()
        } else {
            panic!("unexpected selector {selector}")
        }
    }

    fn list_json(test_ids: &[&str]) -> String {
        let mut grouped = BTreeMap::<(&str, &str), Vec<&str>>::new();
        for test_id in test_ids {
            let (binary_part, selector) = test_id.split_once('$').unwrap();
            let (package, binary) = binary_part.split_once("::").unwrap();
            grouped.entry((package, binary)).or_default().push(selector);
        }

        let mut suites = serde_json::Map::new();
        for ((package, binary), selectors) in grouped {
            let mut testcases = serde_json::Map::new();
            for selector in selectors {
                testcases.insert(
                    selector.to_owned(),
                    serde_json::json!({
                        "ignored": false,
                        "filter-match": {"status": "matches"}
                    }),
                );
            }
            suites.insert(
                format!("{package}/{binary}"),
                serde_json::json!({
                    "package-name": package,
                    "binary-name": binary,
                    "testcases": testcases,
                }),
            );
        }
        serde_json::json!({
            "test-count": test_ids.len(),
            "rust-suites": suites,
        })
        .to_string()
    }

    fn execution_json(test_ids: &[&str]) -> String {
        let mut output = String::new();
        for test_id in test_ids {
            output.push_str(&format!(
                "{{\"type\":\"test\",\"event\":\"started\",\"name\":\"{test_id}\"}}\n{{\"type\":\"test\",\"event\":\"ok\",\"name\":\"{test_id}\"}}\n"
            ));
        }
        output
    }

    fn run_mock_verification(
        cargo_args: &[String],
        ci_profile: bool,
    ) -> (QualificationVerification, Vec<Vec<String>>) {
        let status = Command::new("cargo")
            .arg("--version")
            .output()
            .unwrap()
            .status;
        let mut calls = Vec::new();
        let mut runner = |args: Vec<OsString>, libtest_json: bool| {
            let strings: Vec<String> = args
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            calls.push(strings.clone());
            let stdout = match strings.get(1).map(String::as_str) {
                Some("list") | Some("run") => {
                    assert_eq!(libtest_json, strings[1] == "run");
                    let selector = strings
                        .windows(2)
                        .find(|window| window[0] == "-E")
                        .map(|window| window[1].as_str())
                        .expect("list/run selector");
                    let tests = selector_tests(selector);
                    if strings[1] == "list" {
                        list_json(&tests)
                    } else {
                        execution_json(&tests)
                    }
                }
                other => panic!("unexpected cargo-nextest command {other:?}"),
            };
            Ok(Output {
                status,
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
            })
        };

        let verification =
            verify_execution_with_runner(cargo_args, ci_profile, &mut runner).unwrap();
        drop(runner);
        (verification, calls)
    }

    #[test]
    fn direct_workspace_runs_execute_sequential_phases_without_archives() {
        let cargo_args = vec!["--config".to_owned(), RUSTC_WRAPPER_OVERRIDE.to_owned()];
        let (verification, calls) = run_mock_verification(&cargo_args, false);

        assert_eq!(verification.runs, 4);
        assert_eq!(verification.selectors, 14);
        assert_eq!(verification.executable_tests, 14);
        assert_eq!(verification.ignored_tests, 0);
        assert_eq!(verification.feature_refusals, 9);
        assert_eq!(verification.startup_refusals, 2);

        let commands: Vec<&str> = calls.iter().map(|call| call[1].as_str()).collect();
        assert_eq!(
            commands,
            ["list", "run", "list", "run", "list", "run", "list", "run"]
        );

        for call in &calls {
            assert_ne!(call[1], "archive");
            assert!(call.iter().any(|arg| arg == "--locked"));
            assert!(!call.iter().any(|arg| arg == "--archive-file"));
            assert!(!call.iter().any(|arg| arg == "--extract-to"));
            assert!(!call.iter().any(|arg| arg == "--target-dir"));
            assert!(!call.iter().any(|arg| arg == "--profile"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "--config" && window[1] == RUSTC_WRAPPER_OVERRIDE));
        }

        // Phase 1: DefaultWorkspace and ProductionRefusals share default workspace features.
        for call in &calls[0..4] {
            assert!(call.iter().any(|arg| arg == "--workspace"));
            assert!(!call.iter().any(|arg| arg == "--no-default-features"));
            assert!(!call.iter().any(|arg| arg == "--features"));
            assert!(!call.iter().any(|arg| arg == "--lib"));
            assert!(!call.iter().any(|arg| arg == "--test"));
        }
        // Phase 2: NoDefaultBackend.
        for call in &calls[4..6] {
            assert!(!call.iter().any(|arg| arg == "--workspace"));
            assert!(call.iter().any(|arg| arg == "--no-default-features"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "-p" && window[1] == "pqvcs-kernel"));
            assert!(call.iter().any(|arg| arg == "--lib"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "--test" && window[1] == "integration"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "--test" && window[1] == "backend_integration"));
        }
        // Phase 3: FaultInjection.
        for call in &calls[6..8] {
            assert!(!call.iter().any(|arg| arg == "--workspace"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "-p" && window[1] == "pqvcs-cli"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "--features" && window[1] == "fault-injection"));
            assert!(call.iter().any(|arg| arg == "--lib"));
            assert!(call
                .windows(2)
                .any(|window| window[0] == "--test" && window[1] == "fault_integration"));
            assert!(!call
                .windows(2)
                .any(|window| window[0] == "--test" && window[1] == "integration"));
        }
    }

    #[test]
    fn ci_profile_is_propagated_only_to_nextest_run_invocations() {
        let (_verification, calls) = run_mock_verification(&[], true);
        assert_eq!(calls.len(), 8);
        for call in &calls {
            let has_ci_profile = call
                .windows(2)
                .any(|window| window[0] == "--profile" && window[1] == "ci");
            if call[1] == "run" {
                assert!(has_ci_profile, "expected --profile ci in {call:?}");
            } else {
                assert!(!has_ci_profile, "unexpected --profile ci in {call:?}");
            }
        }
    }
}
