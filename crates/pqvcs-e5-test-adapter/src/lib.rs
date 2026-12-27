//! Runner-side adapter for the sans-I/O E5 qualified-test inventory.
//!
//! The adapter owns process effects that `pqvcs-server-core` deliberately does
//! not: it lists and runs `pqvcs-server-core` tests via `cargo nextest`, parses
//! the machine-readable evidence, and passes the evidence to the core
//! comparator.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_nextest_adapter_common::{
    decode_utf8, os_args, parse_test_events, parse_test_list as parse_nextest_list,
    run_cargo as run_cargo_process, run_nextest_with_env as run_nextest_process, TestEventKind,
};
use pqvcs_server_qualification::e5_test_inventory::{
    m4_e5_test_inventory, ExecutionError, ExecutionVerification, FeatureInventory, InventoryError,
    TestExecution, TestStatus, EXECUTION_SCHEMA_VERSION,
};

const PACKAGES: &[&str] = &[
    "pqvcs-server-admission",
    "pqvcs-server-concealment",
    "pqvcs-server-foundation",
    "pqvcs-server-governance",
    "pqvcs-server-hosted-lifecycle",
    "pqvcs-server-hosted-ops",
    "pqvcs-server-hosted-runtime",
    "pqvcs-server-identity",
    "pqvcs-server-ops-core",
    "pqvcs-server-ops-workflows",
    "pqvcs-server-proofs-aux",
    "pqvcs-server-proofs-change",
    "pqvcs-server-proofs-core",
    "pqvcs-server-proofs-custody",
    "pqvcs-server-proofs-witness",
    "pqvcs-server-qualification",
];

fn is_expected_binary(binary: &str) -> bool {
    PACKAGES.iter().any(|package| {
        binary
            .strip_prefix(package)
            .is_some_and(|rest| rest.starts_with("::"))
    })
}

fn package_filter() -> String {
    PACKAGES
        .iter()
        .map(|package| format!("package({package})"))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Execution scope and filter options for the E5 test adapter.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExecutionOptions {
    /// Pass `--workspace` instead of `-p pqvcs-server-core` to `cargo nextest`
    /// so callers sharing a workspace build keep feature-unification
    /// fingerprints aligned.
    pub workspace_build: bool,
    /// Keep `cargo nextest list` unfiltered across `pqvcs-server-core`, but
    /// narrow `cargo nextest run` to the E5 inventory module prefixes.
    pub e5_only: bool,
    /// Optional nextest profile name to pass via `--profile <name>` to
    /// `cargo nextest run`. When `None`, `verify_execution_with_options` falls
    /// back to `NEXTEST_PROFILE` if non-empty, or `"ci"` when `CI` is non-empty.
    pub nextest_profile: Option<String>,
    /// Verify offline nextest evidence files `(list_json, execution_jsonl)`
    /// captured from a workspace run instead of invoking `cargo nextest`.
    pub from_evidence: Option<(PathBuf, PathBuf)>,
    /// Optional prebuilt nextest `.tar.zst` archive to execute instead of
    /// compiling crates.
    pub archive_file: Option<PathBuf>,
    /// Optional destination directory for extracting `archive_file` so
    /// subsequent invocations (including `nextest run`) can reuse it.
    pub extract_to: Option<PathBuf>,
    /// Optional directory containing an already-extracted nextest archive.
    pub extracted_archive_dir: Option<PathBuf>,
}

impl ExecutionOptions {
    fn uses_archive(&self) -> bool {
        self.archive_file.is_some() || self.extracted_archive_dir.is_some()
    }
}

fn take_path_flag_value<'a>(
    flag: &str,
    iter: &mut std::slice::Iter<'a, String>,
) -> Result<&'a str, AdapterError> {
    let value = iter
        .next()
        .ok_or_else(|| AdapterError::InvalidArgs(format!("{flag} requires a path")))?;
    if value.is_empty() {
        return Err(AdapterError::InvalidArgs(format!(
            "{flag} requires a non-empty path"
        )));
    }
    Ok(value.as_str())
}

fn set_unique_path(
    slot: &mut Option<PathBuf>,
    flag: &str,
    value: &str,
) -> Result<(), AdapterError> {
    if value.is_empty() {
        return Err(AdapterError::InvalidArgs(format!(
            "{flag} requires a non-empty path"
        )));
    }
    if slot.replace(PathBuf::from(value)).is_some() {
        return Err(AdapterError::InvalidArgs(format!(
            "{flag} cannot be specified more than once"
        )));
    }
    Ok(())
}

fn validate_options(options: &ExecutionOptions, cargo_args: &[String]) -> Result<(), AdapterError> {
    if options.from_evidence.is_some()
        && (options.workspace_build
            || options.e5_only
            || options.nextest_profile.is_some()
            || options.uses_archive()
            || options.extract_to.is_some()
            || !cargo_args.is_empty())
    {
        return Err(AdapterError::InvalidArgs(
            "--from-evidence cannot be combined with live execution flags or cargo arguments"
                .to_owned(),
        ));
    }
    if options.archive_file.is_some() && options.extracted_archive_dir.is_some() {
        return Err(AdapterError::InvalidArgs(
            "--archive-file and --extracted-archive-dir are mutually exclusive".to_owned(),
        ));
    }
    if options.extract_to.is_some() && options.archive_file.is_none() {
        return Err(AdapterError::InvalidArgs(
            "--extract-to requires --archive-file <path>".to_owned(),
        ));
    }
    if options.uses_archive() && options.workspace_build {
        return Err(AdapterError::InvalidArgs(
            "--workspace-build cannot be combined with --archive-file or --extracted-archive-dir"
                .to_owned(),
        ));
    }
    if options.uses_archive() && !cargo_args.is_empty() {
        return Err(AdapterError::InvalidArgs(
            "--archive-file and --extracted-archive-dir cannot be combined with Cargo arguments"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Parse adapter flags (`--workspace-build`, `--e5-only`, `--profile <name>`,
/// `--profile=<name>`, `--archive-file <path>`, `--extract-to <dir>`,
/// `--extracted-archive-dir <dir>`, `--from-evidence <list.json> <execution.jsonl>`)
/// and return the remaining arguments to forward to `cargo nextest`.
///
/// Any arguments after a literal `--` delimiter are forwarded verbatim to Cargo.
pub fn parse_cli_args(args: &[String]) -> Result<(ExecutionOptions, Vec<String>), AdapterError> {
    let mut options = ExecutionOptions::default();
    let mut cargo_args = Vec::new();
    let mut passthrough = false;
    let mut iter = args.iter();

    while let Some(arg) = iter.next() {
        if passthrough {
            cargo_args.push(arg.clone());
            continue;
        }
        match arg.as_str() {
            "--workspace-build" => options.workspace_build = true,
            "--e5-only" => options.e5_only = true,
            "--profile" => {
                let value = iter.next().ok_or_else(|| {
                    AdapterError::InvalidArgs("--profile requires a profile name".to_owned())
                })?;
                if value.is_empty() || value.starts_with('-') {
                    return Err(AdapterError::InvalidArgs(format!(
                        "--profile requires a valid profile name, got {value:?}"
                    )));
                }
                options.nextest_profile = Some(value.clone());
            }
            "--from-evidence" => {
                let list_path = iter.next().ok_or_else(|| {
                    AdapterError::InvalidArgs(
                        "--from-evidence requires <list.json> <execution.jsonl>".to_owned(),
                    )
                })?;
                let execution_path = iter.next().ok_or_else(|| {
                    AdapterError::InvalidArgs(
                        "--from-evidence requires <list.json> <execution.jsonl>".to_owned(),
                    )
                })?;
                if list_path.is_empty()
                    || list_path.starts_with('-')
                    || execution_path.is_empty()
                    || execution_path.starts_with('-')
                {
                    return Err(AdapterError::InvalidArgs(format!(
                        "--from-evidence requires two valid file paths, got {list_path:?} {execution_path:?}"
                    )));
                }
                options.from_evidence =
                    Some((PathBuf::from(list_path), PathBuf::from(execution_path)));
            }
            "--archive-file" => {
                let value = take_path_flag_value("--archive-file", &mut iter)?;
                set_unique_path(&mut options.archive_file, "--archive-file", value)?;
            }
            "--extract-to" => {
                let value = take_path_flag_value("--extract-to", &mut iter)?;
                set_unique_path(&mut options.extract_to, "--extract-to", value)?;
            }
            "--extracted-archive-dir" => {
                let value = take_path_flag_value("--extracted-archive-dir", &mut iter)?;
                set_unique_path(
                    &mut options.extracted_archive_dir,
                    "--extracted-archive-dir",
                    value,
                )?;
            }
            "--" => passthrough = true,
            _ => {
                if let Some(value) = arg.strip_prefix("--profile=") {
                    if value.is_empty() || value.starts_with('-') {
                        return Err(AdapterError::InvalidArgs(format!(
                            "--profile= requires a valid profile name, got {value:?}"
                        )));
                    }
                    options.nextest_profile = Some(value.to_owned());
                } else if let Some(value) = arg.strip_prefix("--archive-file=") {
                    set_unique_path(&mut options.archive_file, "--archive-file", value)?;
                } else if let Some(value) = arg.strip_prefix("--extract-to=") {
                    set_unique_path(&mut options.extract_to, "--extract-to", value)?;
                } else if let Some(value) = arg.strip_prefix("--extracted-archive-dir=") {
                    set_unique_path(
                        &mut options.extracted_archive_dir,
                        "--extracted-archive-dir",
                        value,
                    )?;
                } else {
                    cargo_args.push(arg.clone());
                }
            }
        }
    }

    validate_options(&options, &cargo_args)?;
    Ok((options, cargo_args))
}

/// Resolve the effective nextest profile from explicit options and environment
/// values (`NEXTEST_PROFILE`, then `CI`).
pub fn resolve_nextest_profile(
    explicit: Option<&str>,
    nextest_profile_env: Option<&str>,
    ci_env: Option<&str>,
) -> Option<String> {
    if let Some(profile) = explicit.filter(|value| !value.is_empty()) {
        return Some(profile.to_owned());
    }
    if let Some(profile) = nextest_profile_env.filter(|value| !value.is_empty()) {
        return Some(profile.to_owned());
    }
    if ci_env.is_some_and(|value| !value.is_empty()) {
        return Some("ci".to_owned());
    }
    None
}

fn resolve_nextest_profile_from_env(explicit: Option<&str>) -> Option<String> {
    let nextest_profile_env = std::env::var("NEXTEST_PROFILE").ok();
    let ci_env = std::env::var_os("CI").filter(|value| !value.is_empty());
    resolve_nextest_profile(
        explicit,
        nextest_profile_env.as_deref(),
        ci_env.as_ref().map(|_| "1"),
    )
}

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
    /// Invalid adapter CLI arguments.
    InvalidArgs(String),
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
            Self::InvalidArgs(detail) => {
                write!(f, "E5 test adapter invalid arguments: {detail}")
            }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveSource<'a> {
    Extract {
        archive_file: &'a Path,
        extract_to: Option<&'a Path>,
        workspace_root: &'a Path,
    },
    Extracted {
        extracted_dir: &'a Path,
        workspace_root: &'a Path,
    },
}

impl<'a> ArchiveSource<'a> {
    fn from_options(options: &'a ExecutionOptions, workspace_root: &'a Path) -> Option<Self> {
        if let Some(extracted_dir) = options.extracted_archive_dir.as_deref() {
            Some(Self::Extracted {
                extracted_dir,
                workspace_root,
            })
        } else {
            options
                .archive_file
                .as_deref()
                .map(|archive_file| Self::Extract {
                    archive_file,
                    extract_to: options.extract_to.as_deref(),
                    workspace_root,
                })
        }
    }

    fn into_reused(self) -> Self {
        match self {
            Self::Extract {
                extract_to: Some(extract_to),
                workspace_root,
                ..
            } => Self::Extracted {
                extracted_dir: extract_to,
                workspace_root,
            },
            other => other,
        }
    }
}

fn push_archive_source_args(args: &mut Vec<OsString>, source: ArchiveSource<'_>) {
    match source {
        ArchiveSource::Extract {
            archive_file,
            extract_to,
            workspace_root,
        } => {
            args.push(OsString::from("--archive-file"));
            args.push(archive_file.as_os_str().to_os_string());
            if let Some(extract_to) = extract_to {
                args.push(OsString::from("--extract-to"));
                args.push(extract_to.as_os_str().to_os_string());
            }
            args.push(OsString::from("--workspace-remap"));
            args.push(workspace_root.as_os_str().to_os_string());
        }
        ArchiveSource::Extracted {
            extracted_dir,
            workspace_root,
        } => {
            let target_dir = extracted_dir.join("target");
            let nextest_dir = target_dir.join("nextest");
            args.push(OsString::from("--cargo-metadata"));
            args.push(nextest_dir.join("cargo-metadata.json").into_os_string());
            args.push(OsString::from("--binaries-metadata"));
            args.push(nextest_dir.join("binaries-metadata.json").into_os_string());
            args.push(OsString::from("--target-dir-remap"));
            args.push(target_dir.into_os_string());
            args.push(OsString::from("--workspace-remap"));
            args.push(workspace_root.as_os_str().to_os_string());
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
                        action: "create temporary archive extraction directory",
                        source: err,
                    });
                }
            }
        }
        Err(AdapterError::Io {
            action: "create temporary archive extraction directory",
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

fn run_cargo(
    args: Vec<OsString>,
    libtest_json: bool,
    archive_based: bool,
) -> Result<Output, AdapterError> {
    if archive_based {
        run_nextest_process(args, libtest_json, &[]).map_err(|source| AdapterError::Io {
            action: "cargo-nextest process launch",
            source,
        })
    } else {
        run_cargo_process(args, libtest_json).map_err(|source| AdapterError::Io {
            action: "cargo process launch",
            source,
        })
    }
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
    let suites = parse_nextest_list(input).map_err(|detail| evidence_error("test-list", detail))?;

    let mut tests = Vec::new();
    let mut matched_packages = BTreeSet::new();
    for suite in suites {
        if let Some(&expected_package) = PACKAGES.iter().find(|&&pkg| pkg == suite.package_name) {
            matched_packages.insert(expected_package);
            tests.extend(suite.testcases.into_iter().map(|tc| tc.selector));
        }
    }
    for &package in PACKAGES {
        if !matched_packages.contains(package) {
            return Err(evidence_error(
                "test-list",
                format!("no rust-suites entry for package {package}"),
            ));
        }
    }
    Ok(tests)
}

fn parse_execution_results_inner(
    input: &str,
    allow_foreign_binaries: bool,
) -> Result<Vec<ParsedExecution>, AdapterError> {
    let events = parse_test_events(input).map_err(|detail| evidence_error("execution", detail))?;
    let mut executions = Vec::new();
    for event in events {
        let status = match event.kind {
            TestEventKind::Started => continue,
            TestEventKind::Ok => TestStatus::Passed,
            TestEventKind::Failed | TestEventKind::Timeout => TestStatus::Failed,
            TestEventKind::Ignored => TestStatus::Skipped,
        };
        let name = event.name.as_deref().ok_or_else(|| {
            evidence_error(
                "execution",
                format!("line {}: missing name", event.line_number),
            )
        })?;
        let (binary, selector) = name.split_once('$').ok_or_else(|| {
            evidence_error(
                "execution",
                format!(
                    "line {}: name lacks nextest binary separator",
                    event.line_number
                ),
            )
        })?;
        if !is_expected_binary(binary) {
            if allow_foreign_binaries {
                continue;
            }
            return Err(evidence_error(
                "execution",
                format!(
                    "line {}: unexpected test binary {binary}",
                    event.line_number
                ),
            ));
        }
        executions.push(ParsedExecution {
            selector: selector.to_owned(),
            status,
        });
    }
    Ok(executions)
}

/// Parse final per-test events from nextest `libtest-json-plus` output.
pub fn parse_execution_results(input: &str) -> Result<Vec<ParsedExecution>, AdapterError> {
    parse_execution_results_inner(input, false)
}

/// Parse final per-test events from a workspace-wide nextest `libtest-json-plus`
/// stream, ignoring non-`pqvcs-server-*` test binaries.
pub(crate) fn parse_workspace_execution_results(
    input: &str,
) -> Result<Vec<ParsedExecution>, AdapterError> {
    parse_execution_results_inner(input, true)
}

fn build_list_args_with_archive(
    options: &ExecutionOptions,
    cargo_args: &[String],
    archive: Option<ArchiveSource<'_>>,
) -> Vec<OsString> {
    let mut list_args = os_args(&["nextest", "list"]);
    if let Some(source) = archive {
        push_archive_source_args(&mut list_args, source);
    } else {
        list_args.push(OsString::from("--locked"));
        if options.workspace_build {
            list_args.push(OsString::from("--workspace"));
        } else {
            for package in PACKAGES {
                list_args.extend(os_args(&["-p", package]));
            }
        }
    }
    list_args.extend(os_args(&[
        "--ignore-default-filter",
        "--message-format",
        "json",
    ]));
    if archive.is_none() {
        list_args.extend(cargo_args.iter().map(OsString::from));
    }
    list_args
}

/// Build the `cargo` argument vector for `cargo nextest list`.
///
/// The listing command always keeps `--ignore-default-filter` unfiltered so
/// `compare_execution` still catches any uninventoried test added to an E5
/// module.
pub fn build_list_args(options: &ExecutionOptions, cargo_args: &[String]) -> Vec<OsString> {
    let archive = ArchiveSource::from_options(options, Path::new("."));
    build_list_args_with_archive(options, cargo_args, archive)
}

/// Build the nextest filterset expression for `cargo nextest run`.
///
/// When `options.e5_only` is false, all tests in `pqvcs-server-core` are
/// selected. When `options.e5_only` is true, selection narrows to the union of
/// the module prefixes declared in `inventory.features()` within
/// `pqvcs-server-core`.
pub fn build_run_filter(options: &ExecutionOptions, inventory: &FeatureInventory) -> String {
    let packages = package_filter();
    if !options.e5_only {
        return packages;
    }
    let mut seen = BTreeSet::new();
    let mut clauses = Vec::new();
    for (_, feature) in inventory.features() {
        if seen.insert(feature.module) {
            clauses.push(format!("test(/^{}::/)", feature.module));
        }
    }
    if clauses.is_empty() {
        packages
    } else {
        format!("({packages}) & ({})", clauses.join(" | "))
    }
}

fn build_run_args_with_archive(
    options: &ExecutionOptions,
    inventory: &FeatureInventory,
    cargo_args: &[String],
    archive: Option<ArchiveSource<'_>>,
) -> Vec<OsString> {
    let mut run_args = os_args(&["nextest", "run"]);
    if archive.is_none() {
        run_args.push(OsString::from("--locked"));
    }
    if let Some(profile) = options
        .nextest_profile
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        run_args.push(OsString::from("--profile"));
        run_args.push(OsString::from(profile));
    }
    if let Some(source) = archive {
        push_archive_source_args(&mut run_args, source);
    } else if options.workspace_build {
        run_args.push(OsString::from("--workspace"));
    } else {
        for package in PACKAGES {
            run_args.extend(os_args(&["-p", package]));
        }
    }
    let filter = build_run_filter(options, inventory);
    run_args.extend(os_args(&["--ignore-default-filter", "-E"]));
    run_args.push(OsString::from(filter));
    run_args.extend(os_args(&[
        "--retries",
        "0",
        "--no-fail-fast",
        "--message-format",
        "libtest-json-plus",
        "--message-format-version",
        "0.1",
    ]));
    if archive.is_none() {
        run_args.extend(cargo_args.iter().map(OsString::from));
    }
    run_args
}

/// Build the `cargo` argument vector for `cargo nextest run`.
pub fn build_run_args(
    options: &ExecutionOptions,
    inventory: &FeatureInventory,
    cargo_args: &[String],
) -> Vec<OsString> {
    let archive = ArchiveSource::from_options(options, Path::new("."));
    build_run_args_with_archive(options, inventory, cargo_args, archive)
}

fn compare_parsed_evidence(
    inventory: &FeatureInventory,
    listing: &[String],
    parsed: &[ParsedExecution],
) -> Result<ExecutionVerification, AdapterError> {
    let listing_refs: Vec<&str> = listing.iter().map(String::as_str).collect();
    let executions: Vec<TestExecution<'_>> = parsed
        .iter()
        .map(|execution| TestExecution {
            selector: execution.selector.as_str(),
            status: execution.status,
        })
        .collect();
    Ok(inventory.compare_execution(EXECUTION_SCHEMA_VERSION, &listing_refs, &executions)?)
}

/// Verify E5 execution coverage from pre-captured workspace `nextest list`
/// JSON and `libtest-json-plus` execution JSONL strings.
pub(crate) fn verify_evidence(
    list_json: &str,
    execution_jsonl: &str,
) -> Result<ExecutionVerification, AdapterError> {
    let inventory = m4_e5_test_inventory()?;
    let listing = parse_test_list(list_json)?;
    let parsed = parse_workspace_execution_results(execution_jsonl)?;
    compare_parsed_evidence(&inventory, &listing, &parsed)
}

/// Verify E5 execution coverage from pre-captured workspace evidence files.
pub(crate) fn verify_evidence_files(
    list_path: &Path,
    execution_path: &Path,
) -> Result<ExecutionVerification, AdapterError> {
    let list_json = fs::read_to_string(list_path).map_err(|source| AdapterError::Io {
        action: "read test-list evidence",
        source,
    })?;
    let execution_jsonl =
        fs::read_to_string(execution_path).map_err(|source| AdapterError::Io {
            action: "read execution evidence",
            source,
        })?;
    verify_evidence(&list_json, &execution_jsonl)
}

/// List, run and compare `pqvcs-server-core` test evidence with explicit
/// build-scope and filter options.
///
/// `cargo_args` are forwarded to both `nextest list` and `nextest run` so
/// check scripts' `--config` and `--features` flags keep build fingerprints
/// aligned.
pub fn verify_execution_with_options(
    options: &ExecutionOptions,
    cargo_args: &[String],
) -> Result<ExecutionVerification, AdapterError> {
    validate_options(options, cargo_args)?;
    if let Some((list_path, execution_path)) = &options.from_evidence {
        return verify_evidence_files(list_path, execution_path);
    }
    let inventory = m4_e5_test_inventory()?;
    let mut effective_options = options.clone();
    effective_options.nextest_profile =
        resolve_nextest_profile_from_env(options.nextest_profile.as_deref());

    let archive_based = effective_options.uses_archive();
    let workspace_root = if archive_based {
        Some(std::env::current_dir().map_err(|source| AdapterError::Io {
            action: "resolve workspace root",
            source,
        })?)
    } else {
        None
    };
    let _temp_extract_dir =
        if effective_options.archive_file.is_some() && effective_options.extract_to.is_none() {
            Some(TempDirGuard::create("pqvcs-e5-nextest-archive")?)
        } else {
            None
        };
    let list_archive = workspace_root.as_deref().and_then(|root| {
        if let Some(extracted_dir) = effective_options.extracted_archive_dir.as_deref() {
            Some(ArchiveSource::Extracted {
                extracted_dir,
                workspace_root: root,
            })
        } else {
            effective_options
                .archive_file
                .as_deref()
                .map(|archive_file| ArchiveSource::Extract {
                    archive_file,
                    extract_to: effective_options
                        .extract_to
                        .as_deref()
                        .or_else(|| _temp_extract_dir.as_ref().map(TempDirGuard::path)),
                    workspace_root: root,
                })
        }
    });

    let list_args = build_list_args_with_archive(&effective_options, cargo_args, list_archive);
    let list_output = run_cargo(list_args, false, archive_based)?;
    require_success(&list_output, "test list")?;
    let list_json =
        decode_utf8(list_output.stdout).map_err(|detail| evidence_error("test-list", detail))?;
    let listing = parse_test_list(&list_json)?;

    let run_archive = list_archive.map(ArchiveSource::into_reused);
    let run_args =
        build_run_args_with_archive(&effective_options, &inventory, cargo_args, run_archive);
    let run_output = run_cargo(run_args, true, archive_based)?;
    let run_status = run_output.status;
    let run_json =
        decode_utf8(run_output.stdout).map_err(|detail| evidence_error("execution", detail))?;
    let parsed = parse_execution_results(&run_json)?;

    let verification = compare_parsed_evidence(&inventory, &listing, &parsed)?;
    if !run_status.success() {
        return Err(AdapterError::CommandFailed {
            phase: "test run",
            status: run_status.to_string(),
        });
    }
    Ok(verification)
}

/// List, run and compare `pqvcs-server-core` test evidence using the default
/// package-scoped options (`-p pqvcs-server-core`, all `pqvcs-server-core`
/// tests).
pub fn verify_execution(cargo_args: &[String]) -> Result<ExecutionVerification, AdapterError> {
    verify_execution_with_options(&ExecutionOptions::default(), cargo_args)
}

#[cfg(test)]
mod tests;
