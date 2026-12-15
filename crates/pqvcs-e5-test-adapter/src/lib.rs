//! Runner-side adapter for the sans-I/O E5 qualified-test inventory.
//!
//! The adapter owns process effects that `pqvcs-server-core` deliberately does
//! not: it lists and runs `pqvcs-server-core` directly on the workspace nextest
//! build, parses the machine-readable evidence, and passes the evidence to the
//! core comparator.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::process::{Command, Output, Stdio};

use pqvcs_server_core::e5_test_inventory::{
    m4_e5_test_inventory, ExecutionError, ExecutionVerification, InventoryError, TestExecution,
    TestStatus, EXECUTION_SCHEMA_VERSION,
};
use serde_json::Value;

const PACKAGE: &str = "pqvcs-server-core";

/// One parsed final test execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedExecution {
    /// Exact module-qualified Rust test selector.
    pub selector: String,
    /// Final execution state.
    pub status: TestStatus,
}

/// Adapter failure before or during execution comparison.
#[derive(Debug)]
pub enum AdapterError {
    /// Launching a cargo/nextest subprocess failed.
    Io {
        /// Operation being performed.
        action: &'static str,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// A cargo/nextest process exited unsuccessfully.
    CommandFailed {
        /// Command phase.
        phase: &'static str,
        /// Process exit status.
        status: String,
    },
    /// Machine-readable evidence was malformed.
    Evidence {
        /// Evidence phase.
        phase: &'static str,
        /// Detailed parse/shape error.
        detail: String,
    },
    /// The canonical inventory did not compile.
    Inventory(InventoryError),
    /// Actual evidence did not satisfy the comparator.
    Execution(ExecutionError),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { action, source } => {
                write!(f, "E5 test adapter I/O error during {action}: {source}")
            }
            Self::CommandFailed { phase, status } => {
                write!(f, "E5 test adapter command failed during {phase}: {status}")
            }
            Self::Evidence { phase, detail } => {
                write!(f, "E5 test adapter malformed {phase} evidence: {detail}")
            }
            Self::Inventory(error) => write!(f, "{error}"),
            Self::Execution(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for AdapterError {}

impl From<InventoryError> for AdapterError {
    fn from(error: InventoryError) -> Self {
        Self::Inventory(error)
    }
}

impl From<ExecutionError> for AdapterError {
    fn from(error: ExecutionError) -> Self {
        Self::Execution(error)
    }
}

fn os_args(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

fn run_cargo(args: Vec<OsString>, libtest_json: bool) -> Result<Output, AdapterError> {
    let mut command = Command::new("cargo");
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if libtest_json {
        command.env("NEXTEST_EXPERIMENTAL_LIBTEST_JSON", "1");
    }
    command.output().map_err(|source| AdapterError::Io {
        action: "cargo process launch",
        source,
    })
}

fn require_success(output: &Output, phase: &'static str) -> Result<(), AdapterError> {
    if output.status.success() {
        Ok(())
    } else {
        Err(AdapterError::CommandFailed {
            phase,
            status: output.status.to_string(),
        })
    }
}

fn evidence_error(phase: &'static str, detail: impl Into<String>) -> AdapterError {
    AdapterError::Evidence {
        phase,
        detail: detail.into(),
    }
}

/// Parse `cargo nextest list --message-format json` output into exact
/// `pqvcs-server-core` test selectors.
pub fn parse_test_list(input: &str) -> Result<Vec<String>, AdapterError> {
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
    let mut total_testcases = 0u64;
    let mut matched_suites = 0usize;
    for (binary_id, suite) in suites {
        let package_name = suite
            .get("package-name")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                evidence_error("test-list", format!("suite {binary_id} lacks package-name"))
            })?;
        let testcases = suite
            .get("testcases")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                evidence_error("test-list", format!("suite {binary_id} lacks testcases"))
            })?;
        total_testcases = total_testcases.saturating_add(testcases.len() as u64);
        if package_name == PACKAGE {
            matched_suites = matched_suites.saturating_add(1);
            tests.extend(testcases.keys().cloned());
        }
    }
    if total_testcases != expected_count {
        return Err(evidence_error(
            "test-list",
            format!("test-count {expected_count} differs from {total_testcases} testcase entries"),
        ));
    }
    if matched_suites == 0 {
        return Err(evidence_error(
            "test-list",
            format!("no rust-suites entry for package {PACKAGE}"),
        ));
    }
    Ok(tests)
}

/// Parse final per-test events from nextest `libtest-json-plus` output.
pub fn parse_execution_results(input: &str) -> Result<Vec<ParsedExecution>, AdapterError> {
    let mut executions = Vec::new();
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
        if event == "started" {
            continue;
        }
        let status = match event {
            "ok" => TestStatus::Passed,
            "failed" | "timeout" => TestStatus::Failed,
            "ignored" => TestStatus::Skipped,
            _ => {
                return Err(evidence_error(
                    "execution",
                    format!("line {line_number}: unknown terminal event {event}"),
                ));
            }
        };
        let name = value.get("name").and_then(Value::as_str).ok_or_else(|| {
            evidence_error("execution", format!("line {line_number}: missing name"))
        })?;
        let (binary, selector) = name.split_once('$').ok_or_else(|| {
            evidence_error(
                "execution",
                format!("line {line_number}: name lacks nextest binary separator"),
            )
        })?;
        if !binary.starts_with("pqvcs-server-core::") {
            return Err(evidence_error(
                "execution",
                format!("line {line_number}: unexpected test binary {binary}"),
            ));
        }
        executions.push(ParsedExecution {
            selector: selector.to_owned(),
            status,
        });
    }
    Ok(executions)
}

/// List, run and compare the unfiltered server-core test evidence directly on
/// the workspace build.
///
/// `cargo_args` are forwarded to both `nextest list` and `nextest run` so
/// check scripts' `--config` and `--features` flags keep workspace build
/// fingerprints aligned.
pub fn verify_execution(cargo_args: &[String]) -> Result<ExecutionVerification, AdapterError> {
    let mut list_args = os_args(&[
        "nextest",
        "list",
        "--locked",
        "--workspace",
        "--ignore-default-filter",
        "--message-format",
        "json",
    ]);
    list_args.extend(cargo_args.iter().map(OsString::from));
    let list_output = run_cargo(list_args, false)?;
    require_success(&list_output, "test list")?;
    let list_json = String::from_utf8(list_output.stdout)
        .map_err(|error| evidence_error("test-list", format!("not UTF-8: {error}")))?;
    let listing = parse_test_list(&list_json)?;

    let mut run_args = os_args(&[
        "nextest",
        "run",
        "--locked",
        "--workspace",
        "--ignore-default-filter",
        "-E",
        "package(pqvcs-server-core)",
        "--retries",
        "0",
        "--no-fail-fast",
        "--message-format",
        "libtest-json-plus",
        "--message-format-version",
        "0.1",
    ]);
    run_args.extend(cargo_args.iter().map(OsString::from));
    let run_output = run_cargo(run_args, true)?;
    let run_status = run_output.status;
    let run_json = String::from_utf8(run_output.stdout)
        .map_err(|error| evidence_error("execution", format!("not UTF-8: {error}")))?;
    let parsed = parse_execution_results(&run_json)?;

    let inventory = m4_e5_test_inventory()?;
    let listing_refs: Vec<&str> = listing.iter().map(String::as_str).collect();
    let executions: Vec<TestExecution<'_>> = parsed
        .iter()
        .map(|execution| TestExecution {
            selector: execution.selector.as_str(),
            status: execution.status,
        })
        .collect();
    let verification =
        inventory.compare_execution(EXECUTION_SCHEMA_VERSION, &listing_refs, &executions)?;
    if !run_status.success() {
        return Err(AdapterError::CommandFailed {
            phase: "test run",
            status: run_status.to_string(),
        });
    }
    Ok(verification)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_parser_extracts_exact_server_core_testcase_names() {
        let input = r#"{"test-count":2,"rust-suites":{"pqvcs-server-core":{"package-name":"pqvcs-server-core","testcases":{"agentrun::tests::kinds_roundtrip":{"ignored":false},"agentrun_boundary::tests::order_preimage_keeps_execution_order":{"ignored":false}}}}}"#;
        assert_eq!(
            parse_test_list(input).unwrap(),
            vec![
                "agentrun::tests::kinds_roundtrip",
                "agentrun_boundary::tests::order_preimage_keeps_execution_order"
            ]
        );
    }

    #[test]
    fn test_list_parser_extracts_server_core_from_multi_package_workspace_listing() {
        let input = r#"{"test-count":4,"rust-suites":{"pqvcs-kernel":{"package-name":"pqvcs-kernel","testcases":{"kernel::tests::alpha":{"ignored":false},"kernel::tests::beta":{"ignored":false}}},"pqvcs-server-core":{"package-name":"pqvcs-server-core","testcases":{"agentrun::tests::kinds_roundtrip":{"ignored":false},"agentrun_boundary::tests::order_preimage_keeps_execution_order":{"ignored":false}}}}}"#;
        assert_eq!(
            parse_test_list(input).unwrap(),
            vec![
                "agentrun::tests::kinds_roundtrip",
                "agentrun_boundary::tests::order_preimage_keeps_execution_order"
            ]
        );
    }

    #[test]
    fn test_list_parser_rejects_missing_server_core_suite_and_count_mismatch() {
        let missing_package = r#"{"test-count":1,"rust-suites":{"x":{"package-name":"other","testcases":{"x::tests::y":{}}}}}"#;
        assert!(parse_test_list(missing_package).is_err());
        let empty_suites = r#"{"test-count":0,"rust-suites":{}}"#;
        assert!(parse_test_list(empty_suites).is_err());
        let count_mismatch = r#"{"test-count":2,"rust-suites":{"x":{"package-name":"pqvcs-server-core","testcases":{"x::tests::y":{}}}}}"#;
        assert!(parse_test_list(count_mismatch).is_err());
        let workspace_count_mismatch = r#"{"test-count":1,"rust-suites":{"other":{"package-name":"other","testcases":{"o::tests::a":{}}},"pqvcs-server-core":{"package-name":"pqvcs-server-core","testcases":{"x::tests::y":{}}}}}"#;
        assert!(parse_test_list(workspace_count_mismatch).is_err());
    }

    #[test]
    fn execution_parser_maps_terminal_events_and_strips_binary_prefix() {
        let input = concat!(
            r#"{"type":"suite","event":"started","test_count":4}"#,
            "\n",
            r#"{"type":"test","event":"started","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::a"}"#,
            "\n",
            r#"{"type":"test","event":"ok","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::a"}"#,
            "\n",
            r#"{"type":"test","event":"failed","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::b"}"#,
            "\n",
            r#"{"type":"test","event":"ignored","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::c"}"#,
            "\n",
            r#"{"type":"test","event":"timeout","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::d"}"#,
            "\n"
        );
        let parsed = parse_execution_results(input).unwrap();
        assert_eq!(
            parsed,
            vec![
                ParsedExecution {
                    selector: "agentrun::tests::a".to_owned(),
                    status: TestStatus::Passed
                },
                ParsedExecution {
                    selector: "agentrun::tests::b".to_owned(),
                    status: TestStatus::Failed
                },
                ParsedExecution {
                    selector: "agentrun::tests::c".to_owned(),
                    status: TestStatus::Skipped
                },
                ParsedExecution {
                    selector: "agentrun::tests::d".to_owned(),
                    status: TestStatus::Failed
                },
            ]
        );
    }

    #[test]
    fn execution_parser_rejects_unknown_terminal_events_and_foreign_binaries() {
        let unknown = r#"{"type":"test","event":"mystery","name":"pqvcs-server-core::pqvcs_server_core$agentrun::tests::a"}"#;
        assert!(parse_execution_results(unknown).is_err());
        let foreign = r#"{"type":"test","event":"ok","name":"other::bin$agentrun::tests::a"}"#;
        assert!(parse_execution_results(foreign).is_err());
    }
}
