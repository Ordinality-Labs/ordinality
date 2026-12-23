//! Head-to-head everyday-speed workloads for `ord`, `git` and `jj` (M9 SCRUM-353).
//!
//! Every tool runs on its own copy of one seeded Git fixture, so the file
//! contents, history and dirty files are identical. The fixture is a pure
//! function of [`FixtureConfig`] (see [`fixture_stream`]). Times are
//! end-to-end wall time of the CLI process (spawn included), in microseconds.
//! Results are measurements, not targets met.
//!
//! shortcut: only the warm cache state is measured (one untimed warm-up run
//! per workload); a cold-cache pass needs OS-specific cache dropping, add it
//! with the rehearsal benchmark.
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use rand_chacha::rand_core::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

use crate::stats::nearest_rank;
use crate::workload::below;

/// The result schema identifier.
pub const RESULT_SCHEMA: &str = "pqvcs/m9-bench-result/v1";

/// Files modified in the working copy before `status` and `diff`.
const DIRTY_FILES: usize = 5;
/// Revisions `log` prints.
const LOG_COUNT: &str = "20";
/// Files each fixture commit after the first changes.
const FILES_PER_COMMIT: u64 = 3;
/// Fixed author time of the first fixture commit (Unix seconds).
const TIME_BASE: u64 = 1_700_000_000;

/// Errors of a comparison run.
#[derive(Debug)]
pub enum CompareError {
    /// A filesystem or process I/O failure.
    Io(std::io::Error),
    /// A command exited non-zero or could not be set up.
    Command(String),
}

impl std::fmt::Display for CompareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Command(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for CompareError {}

impl From<std::io::Error> for CompareError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Everything the fixture depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureConfig {
    /// The workload seed.
    pub seed: u64,
    /// Tracked files.
    pub files: u64,
    /// Commits, at least 1.
    pub commits: u64,
}

fn path_of(index: u64) -> String {
    format!("d{}/s{}/f{index}.txt", index % 64, (index / 64) % 64)
}

fn content_of(seed: u64, index: u64, revision: u64) -> Vec<u8> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ index.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    rng.set_stream(revision);
    let mut text = String::new();
    for line in 0..16u32 {
        let _ = writeln!(text, "line {line} {:016x}", rng.next_u64());
    }
    text.into_bytes()
}

fn push_commit(out: &mut Vec<u8>, mark: u64, parent: Option<u64>, time: u64) {
    let message = format!("fixture commit {mark}\n");
    let ident = format!("Bench <bench@example.invalid> {time} +0000");
    out.extend_from_slice(
        format!(
            "commit refs/heads/main\nmark :{mark}\nauthor {ident}\ncommitter {ident}\ndata {}\n{message}",
            message.len()
        )
        .as_bytes(),
    );
    if let Some(p) = parent {
        out.extend_from_slice(format!("from :{p}\n").as_bytes());
    }
}

fn push_file(out: &mut Vec<u8>, path: &str, content: &[u8]) {
    out.extend_from_slice(format!("M 100644 inline {path}\ndata {}\n", content.len()).as_bytes());
    out.extend_from_slice(content);
    out.push(b'\n');
}

/// The `git fast-import` stream of the fixture. Pure: the same config gives
/// the same bytes, so the same commit IDs.
pub fn fixture_stream(config: &FixtureConfig) -> Vec<u8> {
    let mut out = Vec::new();
    push_commit(&mut out, 1, None, TIME_BASE);
    for index in 0..config.files {
        push_file(
            &mut out,
            &path_of(index),
            &content_of(config.seed, index, 0),
        );
    }
    let mut rng = ChaCha20Rng::seed_from_u64(config.seed);
    rng.set_stream(u64::MAX);
    let mut commit = 2u64;
    while commit <= config.commits {
        push_commit(
            &mut out,
            commit,
            Some(commit.saturating_sub(1)),
            TIME_BASE.saturating_add(commit.saturating_mul(60)),
        );
        for _ in 0..FILES_PER_COMMIT {
            let index = below(&mut rng, config.files);
            push_file(
                &mut out,
                &path_of(index),
                &content_of(config.seed, index, commit),
            );
        }
        commit = commit.saturating_add(1);
    }
    out.extend_from_slice(b"done\n");
    out
}

/// The files [`dirty`] changes, spread evenly through the tree.
fn dirty_paths(config: &FixtureConfig) -> Vec<u64> {
    let step = config
        .files
        .checked_div(DIRTY_FILES as u64)
        .unwrap_or(1)
        .max(1);
    (0..DIRTY_FILES as u64)
        .map(|i| i.saturating_mul(step))
        .filter(|i| *i < config.files)
        .collect()
}

/// Appends one line to each dirty file, so `salt` makes each call differ.
fn dirty(dir: &Path, config: &FixtureConfig, salt: u64) -> Result<(), CompareError> {
    for index in dirty_paths(config) {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(dir.join(path_of(index)))?;
        writeln!(f, "edit {salt}")?;
    }
    Ok(())
}

/// A command line: program and arguments.
type Argv = Vec<String>;

fn argv(items: &[&str]) -> Argv {
    items.iter().map(|s| (*s).to_string()).collect()
}

/// Runs `program args` in `dir` with output discarded. Returns elapsed
/// microseconds.
fn run_timed(program: &Path, args: &[String], dir: &Path) -> Result<u64, CompareError> {
    let start = Instant::now();
    let status = Command::new(program)
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("JJ_USER", "Bench")
        .env("JJ_EMAIL", "bench@example.invalid")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    let micros = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    if status.status.success() {
        Ok(micros)
    } else {
        Err(CompareError::Command(format!(
            "{} {} failed ({}): {}",
            program.display(),
            args.join(" "),
            status.status,
            String::from_utf8_lossy(&status.stderr).trim()
        )))
    }
}

/// A tool under test.
#[derive(Debug, Clone)]
pub struct Tool {
    /// `ord`, `git` or `jj`.
    pub name: &'static str,
    /// The executable.
    pub program: PathBuf,
    /// `Ok(version line)`, or `Err(reason)` when it cannot run.
    pub probe: Result<String, String>,
}

impl Tool {
    /// Runs `<program> --version` (`ord version` for ord). A spawn failure or non-zero exit means the
    /// tool is unavailable, with the reason recorded.
    pub fn detect(name: &'static str, program: PathBuf) -> Self {
        let probe = match Command::new(&program)
            .arg(if name == "ord" {
                "version"
            } else {
                "--version"
            })
            .output()
        {
            Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string()),
            Ok(o) => Err(format!("`--version` exited with {}", o.status)),
            Err(e) => Err(format!("not runnable: {e}")),
        };
        Self {
            name,
            program,
            probe,
        }
    }
}

/// The workloads, in report order.
pub const WORKLOADS: [&str; 4] = ["status", "log", "diff", "save"];

/// The steps of `workload` for `tool`, or `None` when the tool has no such
/// command.
fn steps(tool: &str, workload: &str) -> Option<Vec<Argv>> {
    Some(match (tool, workload) {
        ("git", "status") => vec![argv(&["status", "--porcelain"])],
        ("git", "log") => vec![argv(&["log", "-n", LOG_COUNT, "--oneline"])],
        ("git", "diff") => vec![argv(&["diff", "--no-color"])],
        ("git", "save") => vec![argv(&["add", "-A"]), argv(&["commit", "-q", "-m", "bench"])],
        ("jj", "status") => vec![argv(&["--no-pager", "status"])],
        ("jj", "log") => vec![argv(&["--no-pager", "log", "-n", LOG_COUNT, "--no-graph"])],
        ("jj", "diff") => vec![argv(&["--no-pager", "diff"])],
        ("jj", "save") => vec![argv(&["commit", "-m", "bench"])],
        ("ord", "status") => vec![argv(&["status"])],
        ("ord", "log") => vec![argv(&["log", "-n", LOG_COUNT])],
        ("ord", "diff") => vec![argv(&["--no-pager", "--color=never", "diff"])],
        ("ord", "save") => vec![argv(&["save", "-m", "bench"])],
        _ => return None,
    })
}

/// One tool's numbers for one workload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Measured: samples in microseconds.
    Measured(Vec<u64>),
    /// Not run, with the reason.
    Skipped(String),
}

/// One row of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Workload name.
    pub workload: &'static str,
    /// Tool name.
    pub tool: &'static str,
    /// What happened.
    pub outcome: Outcome,
}

/// One timed step of the first-five-minutes script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstStep {
    /// What the step does.
    pub name: &'static str,
    /// The command line, for the record.
    pub command: String,
    /// Elapsed microseconds.
    pub micros: u64,
}

/// Configuration of a run.
#[derive(Debug, Clone)]
pub struct CompareConfig {
    /// The fixture.
    pub fixture: FixtureConfig,
    /// Timed iterations per workload.
    pub iterations: usize,
    /// Scratch directory, created if missing and removed by the caller.
    pub scratch: PathBuf,
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), CompareError> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Builds the Git fixture in `dir` with `git fast-import`. Returns HEAD's ID.
pub fn build_fixture(
    git: &Path,
    config: &FixtureConfig,
    dir: &Path,
) -> Result<String, CompareError> {
    fs::create_dir_all(dir)?;
    let git_run = |args: &[&str]| -> Result<String, CompareError> {
        let o = Command::new(git).args(args).current_dir(dir).output()?;
        if o.status.success() {
            Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
        } else {
            Err(CompareError::Command(format!(
                "git {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&o.stderr).trim()
            )))
        }
    };
    git_run(&["init", "-q", "-b", "main"])?;
    git_run(&["config", "user.name", "Bench"])?;
    git_run(&["config", "user.email", "bench@example.invalid"])?;
    git_run(&["config", "core.autocrlf", "false"])?;
    let mut child = Command::new(git)
        .args(["fast-import", "--quiet"])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&fixture_stream(config))?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(CompareError::Command(format!(
            "git fast-import failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    git_run(&["reset", "-q", "--hard", "main"])?;
    git_run(&["rev-parse", "HEAD"])
}

/// Prepares `tool`'s own copy of the fixture (with the tool's repo set up).
fn prepare(tool: &Tool, fixture: &Path, root: &Path) -> Result<PathBuf, CompareError> {
    let dir = root.join(tool.name);
    copy_dir(fixture, &dir)?;
    match tool.name {
        "ord" => {
            run_timed(&tool.program, &argv(&["init"]), &dir)?;
        }
        "jj" => {
            run_timed(&tool.program, &argv(&["git", "init", "--colocate"]), &dir)?;
        }
        _ => {}
    }
    Ok(dir)
}

fn measure(
    tool: &Tool,
    workload: &str,
    plan: &[Argv],
    dir: &Path,
    config: &CompareConfig,
) -> Result<Vec<u64>, CompareError> {
    let mut samples = Vec::new();
    // Iteration 0 is the untimed warm-up.
    for i in 0..=config.iterations {
        // Dirty the tree before each run: `save` needs new changes every
        // time, and the other workloads read the same dirty files.
        let salt = u64::try_from(i).unwrap_or(0);
        if workload == "save" || i == 0 {
            dirty(dir, &config.fixture, salt)?;
        }
        let mut total = 0u64;
        for step in plan {
            total = total.saturating_add(run_timed(&tool.program, step, dir)?);
        }
        if i > 0 {
            samples.push(total);
        }
    }
    Ok(samples)
}

/// Runs every workload for every tool.
pub fn run_comparison(
    tools: &[Tool],
    config: &CompareConfig,
    fixture: &Path,
) -> Result<Vec<Row>, CompareError> {
    let mut rows = Vec::new();
    for tool in tools {
        let prepared = match &tool.probe {
            Ok(_) => Some(prepare(tool, fixture, &config.scratch)?),
            Err(_) => None,
        };
        for workload in WORKLOADS {
            let outcome = match (&tool.probe, &prepared, steps(tool.name, workload)) {
                (Err(reason), _, _) => {
                    Outcome::Skipped(format!("{} unavailable: {reason}", tool.name))
                }
                (_, _, None) => {
                    Outcome::Skipped(format!("{} has no `{workload}` command", tool.name))
                }
                (_, Some(dir), Some(plan)) => {
                    Outcome::Measured(measure(tool, workload, &plan, dir, config)?)
                }
                (_, None, _) => Outcome::Skipped("not prepared".to_string()),
            };
            rows.push(Row {
                workload,
                tool: tool.name,
                outcome,
            });
        }
    }
    Ok(rows)
}

/// Times the first five minutes in an existing `.git` clone: `ord init`
/// through first save, status, log and Git sync.
pub fn first_five_minutes(
    ord: &Tool,
    config: &CompareConfig,
    fixture: &Path,
) -> Result<Vec<FirstStep>, CompareError> {
    let dir = config.scratch.join("first-five");
    copy_dir(fixture, &dir)?;
    let script: [(&'static str, Argv); 5] = [
        ("init in existing .git repository", argv(&["init"])),
        ("first save", argv(&["save", "-m", "first save"])),
        ("status", argv(&["status"])),
        ("log", argv(&["log", "-n", "5"])),
        ("git sync", argv(&["git", "sync"])),
    ];
    let mut out = Vec::new();
    for (name, args) in script {
        if name == "first save" {
            dirty(&dir, &config.fixture, 1)?;
        }
        let micros = run_timed(&ord.program, &args, &dir)?;
        out.push(FirstStep {
            name,
            command: format!("ord {}", args.join(" ")),
            micros,
        });
    }
    Ok(out)
}

/// The median and 95th percentile (nearest rank) of `samples`.
pub fn median_p95(samples: &[u64]) -> Option<(u64, u64)> {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    Some((nearest_rank(&sorted, 50)?, nearest_rank(&sorted, 95)?))
}

/// Quotes `s` as a JSON string.
fn js(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// What machine the numbers came from.
#[derive(Debug, Clone)]
pub struct Host {
    /// Operating system and architecture.
    pub os: String,
    /// CPU model, or "unknown".
    pub cpu_model: String,
    /// Logical cores.
    pub cpu_cores: usize,
}

impl Host {
    /// Reads the host. Windows exposes the CPU through `PROCESSOR_IDENTIFIER`;
    /// Linux through `/proc/cpuinfo`.
    pub fn detect() -> Self {
        let cpu_model = std::env::var("PROCESSOR_IDENTIFIER")
            .unwrap_or_else(|_| crate::output::Environment::detect(0).cpu_model);
        Self {
            os: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
            cpu_model,
            cpu_cores: std::thread::available_parallelism().map_or(0, std::num::NonZero::get),
        }
    }
}

/// The `pqvcs/m9-bench-result/v1` JSON document.
pub fn to_json(
    host: &Host,
    config: &CompareConfig,
    head: &str,
    tools: &[Tool],
    rows: &[Row],
    first: Option<&[FirstStep]>,
) -> String {
    let tools_json: Vec<String> = tools
        .iter()
        .map(|t| match &t.probe {
            Ok(v) => format!(
                "{{\"name\":{},\"available\":true,\"version\":{}}}",
                js(t.name),
                js(v)
            ),
            Err(r) => format!(
                "{{\"name\":{},\"available\":false,\"skipped_reason\":{}}}",
                js(t.name),
                js(r)
            ),
        })
        .collect();
    let rows_json: Vec<String> = rows
        .iter()
        .map(|r| match &r.outcome {
            Outcome::Measured(s) => {
                let (m, p) = median_p95(s).unwrap_or((0, 0));
                format!(
                    "{{\"workload\":{},\"tool\":{},\"status\":\"measured\",\"samples\":{},\"median_us\":{m},\"p95_us\":{p}}}",
                    js(r.workload),
                    js(r.tool),
                    s.len()
                )
            }
            Outcome::Skipped(reason) => format!(
                "{{\"workload\":{},\"tool\":{},\"status\":\"skipped\",\"reason\":{}}}",
                js(r.workload),
                js(r.tool),
                js(reason)
            ),
        })
        .collect();
    let first_json = first.map_or_else(
        || "null".to_string(),
        |steps| {
            let total: u64 = steps.iter().fold(0u64, |a, s| a.saturating_add(s.micros));
            let items: Vec<String> = steps
                .iter()
                .map(|s| {
                    format!(
                        "{{\"step\":{},\"command\":{},\"micros\":{}}}",
                        js(s.name),
                        js(&s.command),
                        s.micros
                    )
                })
                .collect();
            format!("{{\"steps\":[{}],\"total_us\":{total}}}", items.join(","))
        },
    );
    format!(
        "{{\"schema\":{},\"note\":\"These are measurements, not targets met.\",\"host\":{{\"os\":{},\"cpu_model\":{},\"cpu_cores\":{}}},\"fixture\":{{\"seed\":{},\"files\":{},\"commits\":{},\"dirty_files\":{DIRTY_FILES},\"git_head\":{}}},\"cache_state\":\"warm\",\"signing_profile\":\"default\",\"iterations\":{},\"tools\":[{}],\"results\":[{}],\"first_five_minutes\":{first_json}}}\n",
        js(RESULT_SCHEMA),
        js(&host.os),
        js(&host.cpu_model),
        host.cpu_cores,
        config.fixture.seed,
        config.fixture.files,
        config.fixture.commits,
        js(head),
        config.iterations,
        tools_json.join(","),
        rows_json.join(",")
    )
}
