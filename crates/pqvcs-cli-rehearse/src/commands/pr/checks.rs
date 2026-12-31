//! Rich CI check inspection for `ord pr checks`: single-PR snapshot,
//! `--stack` aggregation, `--watch` polling with bounded timeout, and
//! `--failed-logs` bounded failure log retrieval.

use std::fmt::Write as _;
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli_engine::commands::{open_index_read_only, RunContext};
use pqvcs_cli_git::git::remotes::{current_attached_branch, resolve_remote_trunk};

use super::render::{sanitize_multiline, style_check_badge, style_pr_id};
use super::resolve::resolve_pr_number;
use super::stack::{collect_ordered_stack, StackEntry};
use super::stack_status::CheckBucketSummary;
use super::sync::select_best_pr;
use super::{resolve_target_releasing_lock, ForgeOverrideArgs};
use crate::display::escape;
use crate::error::CliError;
use crate::forge::parallel::{run_bounded_parallel, DEFAULT_FORGE_CONCURRENCY};
use crate::forge::remote::resolve_from_git;
use crate::forge::{
    adapter_for, validate_branch_name, validate_remote_name, CheckStatus, ForgeAdapter, ForgeTarget,
};
use crate::git::binary::Git;
use crate::json::{self, JsonObject, JsonSink};
use crate::repo::LockMode;

/// Default polling interval in seconds for `ord pr checks --watch`.
const DEFAULT_WATCH_INTERVAL_SECS: u64 = 10;
/// Minimum polling interval in seconds for `ord pr checks --watch`.
const MIN_WATCH_INTERVAL_SECS: u64 = 1;
/// Default timeout in seconds for `ord pr checks --watch`.
const DEFAULT_WATCH_TIMEOUT_SECS: u64 = 1800;
/// Test-only: watch polling interval in milliseconds, overriding `--interval`.
pub(crate) const WATCH_INTERVAL_ENV: &str = "ORD_TEST_PR_WATCH_INTERVAL_MS";
/// Test-only: watch timeout in milliseconds, overriding `--timeout`.
pub(crate) const WATCH_TIMEOUT_ENV: &str = "ORD_TEST_PR_WATCH_TIMEOUT_MS";
/// Default maximum bytes of failure log output retained per failing check.
pub(super) const DEFAULT_MAX_LOG_BYTES: usize = 16_384;
/// Upper bound on `--max-log-bytes` (1 MiB) to protect terminal/JSON buffers.
const MAX_LOG_BYTES_CAP: usize = 1_048_576;
/// Deterministic non-zero exit status when `ord pr checks --watch` sees failing checks.
pub(crate) const CHECKS_FAILED_EXIT_CODE: u8 = 1;
/// Deterministic non-zero exit status when `ord pr checks --watch` exceeds `--timeout`.
pub(crate) const CHECKS_TIMEOUT_EXIT_CODE: u8 = 124;

/// Arguments of `ord pr checks`.
#[derive(Debug)]
pub struct PrChecksArgs {
    /// Pull request or merge request number (inferred from current branch when omitted; conflicts with `--stack`).
    pub number: Option<u64>,
    /// Aggregate CI checks for every branch in the local stack in bottom-to-top order.
    pub stack: bool,
    /// Override the trunk / base branch for `--stack` (defaults to remote trunk or `main`).
    pub base: Option<String>,
    /// Poll until no checks remain in the `pending` bucket or `--timeout` expires.
    pub watch: bool,
    /// Polling interval in seconds when `--watch` is enabled (minimum 1s, default 10s).
    pub interval: u64,
    /// Maximum wait time in seconds when `--watch` is enabled (default 1800s).
    pub timeout: u64,
    /// Stop watching immediately as soon as any check fails (used with `--watch`).
    pub fail_fast: bool,
    /// Only show and evaluate required checks.
    pub required: bool,
    /// Fetch bounded failure logs for checks in the `fail` bucket.
    pub failed_logs: bool,
    /// Maximum bytes of failure log output retained per failing check (default 16384).
    pub max_log_bytes: usize,
    /// Shared forge overrides.
    pub overrides: ForgeOverrideArgs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundedLog {
    pub content: String,
    pub truncated: bool,
    pub original_bytes: usize,
    pub returned_bytes: usize,
    pub error: Option<String>,
}

struct CheckWithLog {
    check: CheckStatus,
    log: Option<BoundedLog>,
}

struct StackChecksRow {
    position: usize,
    entry: StackEntry,
    is_current: bool,
    number: Option<u64>,
    summary: CheckBucketSummary,
    checks: Vec<CheckWithLog>,
}

pub(super) struct WatchOutcome {
    pub(super) watched: bool,
    pub(super) timed_out: bool,
    pub(super) polls: u64,
}

pub(super) fn checks(args: &PrChecksArgs, ctx: &RunContext) -> Result<(), CliError> {
    validate_checks_args(args)?;
    if args.stack {
        checks_stack(args, ctx)
    } else {
        checks_single(args, ctx)
    }
}

pub(crate) fn validate_checks_args(args: &PrChecksArgs) -> Result<(), CliError> {
    if args.interval < MIN_WATCH_INTERVAL_SECS {
        return Err(CliError::Forge(format!(
            "watch --interval must be at least {MIN_WATCH_INTERVAL_SECS} second"
        )));
    }
    if args.timeout == 0 {
        return Err(CliError::Forge(
            "watch --timeout must be at least 1 second".to_owned(),
        ));
    }
    if args.max_log_bytes == 0 || args.max_log_bytes > MAX_LOG_BYTES_CAP {
        return Err(CliError::Forge(format!(
            "--max-log-bytes must be between 1 and {MAX_LOG_BYTES_CAP}"
        )));
    }
    Ok(())
}

/// Truncates `raw` to at most `max_bytes` on a UTF-8 character boundary.
pub(crate) fn truncate_log_output(raw: &str, max_bytes: usize) -> BoundedLog {
    let original_bytes = raw.len();
    if original_bytes <= max_bytes {
        return BoundedLog {
            content: raw.to_owned(),
            truncated: false,
            original_bytes,
            returned_bytes: original_bytes,
            error: None,
        };
    }
    let mut end = max_bytes.min(original_bytes);
    while end > 0 && !raw.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let content = raw.get(..end).unwrap_or_default().to_owned();
    let returned_bytes = content.len();
    BoundedLog {
        content,
        truncated: true,
        original_bytes,
        returned_bytes,
        error: None,
    }
}

fn checks_single(args: &PrChecksArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let (target, _) = resolve_target_releasing_lock(ctx, &overrides)?;
    let adapter = adapter_for(target.kind);
    let number = resolve_pr_number(args.number, ctx, adapter.as_ref(), &target)?;

    let (items, watch_outcome) =
        poll_until_settled(args, || adapter.checks(&target, number, args.required))?;
    let summary = CheckBucketSummary::from_checks(&items);
    let enriched = attach_failed_logs(
        adapter.as_ref(),
        &target,
        items,
        args.failed_logs,
        args.max_log_bytes,
    );

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr checks", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_u64("number", number);
                obj.field_object("summary", |s| summary.write_json(s));
                obj.field_array("checks", |arr| {
                    for item in &enriched {
                        arr.object(|o| write_check_with_log_json(o, item));
                    }
                });
                if watch_outcome.watched {
                    obj.field_bool("watched", true);
                    obj.field_bool("timed_out", watch_outcome.timed_out);
                    obj.field_u64("polls", watch_outcome.polls);
                }
            });
        })?;
    } else {
        let style = ctx.presentation().style();
        let mut out = String::new();
        if enriched.is_empty() {
            let _ = writeln!(
                out,
                "{}",
                style.dim(&format!(
                    "No checks found for {} #{} in {}.",
                    target.kind.short_label(),
                    number,
                    escape(target.repo_arg().as_bytes())
                ))
            );
        } else {
            for item in &enriched {
                render_check_line(&mut out, style, item, "");
            }
        }
        if watch_outcome.timed_out {
            let _ = writeln!(
                out,
                "{}",
                style.warning(&format!(
                    "Timed out after {}s while checks were still pending ({} poll(s)).",
                    args.timeout, watch_outcome.polls
                ))
            );
        }
        ctx.print_human(&out)?;
    }

    finish_watch_exit(&watch_outcome, &summary)
}

fn checks_stack(args: &PrChecksArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();

    // Phase 1: open repo under LockMode::Read, gather target, trunk, current
    // branch, and ordered local stack, then release the lock before forge calls.
    let repo = ctx.open_repo(LockMode::Read)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let repo_root = repo.root().to_path_buf();
    let git = Git::find(&repo_root).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let (target, remote_opt) = resolve_from_git(&git, &overrides)?;
    let remote = remote_opt.unwrap_or_else(|| "origin".to_owned());
    validate_remote_name(&remote)?;
    let trunk = match args.base.as_deref() {
        Some(base) => {
            validate_branch_name(base)?;
            base.to_owned()
        }
        None => resolve_remote_trunk(&git, &remote).unwrap_or_else(|| "main".to_owned()),
    };
    validate_branch_name(&trunk)?;
    let current_branch = current_attached_branch(&git);
    let idx = open_index_read_only(&repo)?;
    let stack = collect_ordered_stack(&repo, &idx, &git, &remote, &trunk)?;
    drop(idx);
    drop(repo);

    // Phase 2: resolve PR/MR numbers for each stack branch with no repo lock held.
    let adapter = adapter_for(target.kind);
    let lookup_results = run_bounded_parallel(&stack, DEFAULT_FORGE_CONCURRENCY, |entry| {
        adapter.find_by_head(&target, &entry.head_ref, "all")
    })?;
    let matched_numbers: Vec<Option<u64>> = lookup_results
        .iter()
        .map(|matches| select_best_pr(matches).map(|pr| pr.number))
        .collect();

    // Phase 3: fetch checks (and optionally watch until settled) in bounded parallel.
    let (per_entry_checks, watch_outcome) = poll_stack_until_settled(args, || {
        run_bounded_parallel(&matched_numbers, DEFAULT_FORGE_CONCURRENCY, |num_opt| {
            let Some(number) = *num_opt else {
                return Ok(Vec::new());
            };
            adapter.checks(&target, number, args.required)
        })
    })?;

    let mut aggregate = CheckBucketSummary::default();
    let mut rows = Vec::with_capacity(stack.len());
    for (idx, ((entry, number), check_list)) in stack
        .into_iter()
        .zip(matched_numbers)
        .zip(per_entry_checks)
        .enumerate()
    {
        let is_current = current_branch.as_deref() == Some(entry.head_ref.as_str());
        let summary = CheckBucketSummary::from_checks(&check_list);
        aggregate.total = aggregate.total.saturating_add(summary.total);
        aggregate.pass = aggregate.pass.saturating_add(summary.pass);
        aggregate.fail = aggregate.fail.saturating_add(summary.fail);
        aggregate.pending = aggregate.pending.saturating_add(summary.pending);
        aggregate.skipping = aggregate.skipping.saturating_add(summary.skipping);
        aggregate.cancel = aggregate.cancel.saturating_add(summary.cancel);
        let checks = attach_failed_logs(
            adapter.as_ref(),
            &target,
            check_list,
            args.failed_logs,
            args.max_log_bytes,
        );
        rows.push(StackChecksRow {
            position: idx.saturating_add(1),
            entry,
            is_current,
            number,
            summary,
            checks,
        });
    }

    if ctx.is_json() {
        let repo_arg = target.repo_arg();
        json::print_success_stream(ctx, "pr checks", |w| {
            w.object(|obj| {
                obj.field_str("forge", target.kind.as_str());
                obj.field_str("repo", &repo_arg);
                obj.field_str("trunk", &trunk);
                obj.field_opt_str("branch", current_branch.as_deref());
                obj.field_bool("stack", true);
                obj.field_object("summary", |s| aggregate.write_json(s));
                obj.field_array("entries", |arr| {
                    for row in &rows {
                        arr.object(|o| {
                            o.field_u64("position", row.position as u64);
                            o.field_str("head_ref", &row.entry.head_ref);
                            o.field_str("base_ref", &row.entry.base_ref);
                            o.field_bool("is_current", row.is_current);
                            o.field_opt_u64("number", row.number);
                            o.field_object("summary", |s| row.summary.write_json(s));
                            o.field_array("checks", |checks_arr| {
                                for item in &row.checks {
                                    checks_arr.object(|c| write_check_with_log_json(c, item));
                                }
                            });
                        });
                    }
                });
                if watch_outcome.watched {
                    obj.field_bool("watched", true);
                    obj.field_bool("timed_out", watch_outcome.timed_out);
                    obj.field_u64("polls", watch_outcome.polls);
                }
            });
        })?;
    } else {
        let style = ctx.presentation().style();
        let label = target.kind.short_label();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Stack checks for {} ({}, trunk: {trunk}):",
            escape(target.repo_arg().as_bytes()),
            target.kind.as_str()
        );
        if rows.is_empty() {
            let _ = writeln!(out, "  No local stack branches ahead of {trunk}.");
        } else {
            for row in &rows {
                let marker = if row.is_current { "*" } else { " " };
                let pr_part = match row.number {
                    Some(num) => style_pr_id(style, label, num),
                    None => "(no PR)".to_owned(),
                };
                let checks_part = if row.summary.total == 0 {
                    "none".to_owned()
                } else {
                    format!(
                        "{} (pass={} fail={} pending={})",
                        row.summary.overall_status(),
                        row.summary.pass,
                        row.summary.fail,
                        row.summary.pending
                    )
                };
                let _ = writeln!(
                    out,
                    " {marker}{}. {} -> {} | {pr_part} | checks: {checks_part}",
                    row.position,
                    escape(row.entry.head_ref.as_bytes()),
                    escape(row.entry.base_ref.as_bytes())
                );
                for item in &row.checks {
                    render_check_line(&mut out, style, item, "    ");
                }
            }
        }
        if watch_outcome.timed_out {
            let _ = writeln!(
                out,
                "{}",
                style.warning(&format!(
                    "Timed out after {}s while stack checks were still pending ({} poll(s)).",
                    args.timeout, watch_outcome.polls
                ))
            );
        }
        ctx.print_human(&out)?;
    }

    finish_watch_exit(&watch_outcome, &aggregate)
}

pub(super) fn resolve_watch_duration(seconds: u64, env_override: Option<&str>) -> Duration {
    if let Some(ms) = env_override
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
    {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(seconds)
}

pub(super) fn resolve_watch_timings(args: &PrChecksArgs) -> (Duration, Duration) {
    let interval = resolve_watch_duration(
        args.interval,
        crate::env::var(WATCH_INTERVAL_ENV).ok().as_deref(),
    );
    let timeout = resolve_watch_duration(
        args.timeout,
        crate::env::var(WATCH_TIMEOUT_ENV).ok().as_deref(),
    );
    (interval, timeout)
}

pub(super) fn poll_until_settled<F>(
    args: &PrChecksArgs,
    mut fetch: F,
) -> Result<(Vec<CheckStatus>, WatchOutcome), CliError>
where
    F: FnMut() -> Result<Vec<CheckStatus>, CliError>,
{
    let (interval, timeout) = resolve_watch_timings(args);
    let start = Instant::now();
    let mut polls: u64 = 0;

    loop {
        polls = polls.saturating_add(1);
        let items = fetch()?;
        if !args.watch {
            return Ok((
                items,
                WatchOutcome {
                    watched: false,
                    timed_out: false,
                    polls,
                },
            ));
        }
        let has_failed = items.iter().any(is_failed_check_bucket);
        let has_pending = items.iter().any(|c| c.bucket == "pending");
        if (args.fail_fast && has_failed) || !has_pending {
            return Ok((
                items,
                WatchOutcome {
                    watched: true,
                    timed_out: false,
                    polls,
                },
            ));
        }
        let elapsed = start.elapsed();
        if elapsed >= timeout {
            return Ok((
                items,
                WatchOutcome {
                    watched: true,
                    timed_out: true,
                    polls,
                },
            ));
        }
        let remaining = timeout.saturating_sub(elapsed);
        thread::sleep(interval.min(remaining));
    }
}

pub(super) fn poll_stack_until_settled<F>(
    args: &PrChecksArgs,
    mut fetch: F,
) -> Result<(Vec<Vec<CheckStatus>>, WatchOutcome), CliError>
where
    F: FnMut() -> Result<Vec<Vec<CheckStatus>>, CliError>,
{
    let (interval, timeout) = resolve_watch_timings(args);
    let start = Instant::now();
    let mut polls: u64 = 0;

    loop {
        polls = polls.saturating_add(1);
        let all_items = fetch()?;
        if !args.watch {
            return Ok((
                all_items,
                WatchOutcome {
                    watched: false,
                    timed_out: false,
                    polls,
                },
            ));
        }
        let has_failed = all_items
            .iter()
            .any(|list| list.iter().any(is_failed_check_bucket));
        let has_pending = all_items
            .iter()
            .any(|list| list.iter().any(|c| c.bucket == "pending"));
        if (args.fail_fast && has_failed) || !has_pending {
            return Ok((
                all_items,
                WatchOutcome {
                    watched: true,
                    timed_out: false,
                    polls,
                },
            ));
        }
        let elapsed = start.elapsed();
        if elapsed >= timeout {
            return Ok((
                all_items,
                WatchOutcome {
                    watched: true,
                    timed_out: true,
                    polls,
                },
            ));
        }
        let remaining = timeout.saturating_sub(elapsed);
        thread::sleep(interval.min(remaining));
    }
}

fn is_failed_check_bucket(check: &CheckStatus) -> bool {
    matches!(
        check.bucket.trim().to_ascii_lowercase().as_str(),
        "fail" | "failed" | "failure" | "error" | "timed_out" | "action_required" | "cancel"
    )
}

fn attach_failed_logs(
    adapter: &dyn ForgeAdapter,
    target: &ForgeTarget,
    checks: Vec<CheckStatus>,
    include_failed_logs: bool,
    max_log_bytes: usize,
) -> Vec<CheckWithLog> {
    checks
        .into_iter()
        .map(|check| {
            let log = if include_failed_logs && check.bucket == "fail" {
                match adapter.check_logs(target, &check) {
                    Ok(raw) => Some(truncate_log_output(&raw, max_log_bytes)),
                    Err(err) => Some(BoundedLog {
                        content: String::new(),
                        truncated: false,
                        original_bytes: 0,
                        returned_bytes: 0,
                        error: Some(err.to_string()),
                    }),
                }
            } else {
                None
            };
            CheckWithLog { check, log }
        })
        .collect()
}

fn finish_watch_exit(
    watch_outcome: &WatchOutcome,
    summary: &CheckBucketSummary,
) -> Result<(), CliError> {
    if !watch_outcome.watched {
        return Ok(());
    }
    if watch_outcome.timed_out {
        return Err(CliError::ForgeExit {
            exit_code: CHECKS_TIMEOUT_EXIT_CODE,
        });
    }
    if summary.fail > 0 || summary.cancel > 0 {
        return Err(CliError::ForgeExit {
            exit_code: CHECKS_FAILED_EXIT_CODE,
        });
    }
    Ok(())
}

fn render_check_line(
    out: &mut String,
    style: crate::term::Style,
    item: &CheckWithLog,
    indent: &str,
) {
    let badge = style_check_badge(style, &item.check.bucket, &item.check.state);
    let name = escape(item.check.name.as_bytes());
    let url_part = if item.check.url.is_empty() {
        String::new()
    } else {
        format!(
            " {}",
            style.dim(&format!("({})", escape(item.check.url.as_bytes())))
        )
    };
    let _ = writeln!(out, "{indent}{badge} {name}{url_part}");
    if let Some(log) = &item.log {
        if let Some(err) = &log.error {
            let _ = writeln!(
                out,
                "{indent}  {}",
                style.warning(&format!(
                    "failed log unavailable: {}",
                    escape(err.as_bytes())
                ))
            );
        } else {
            let _ = writeln!(out, "{indent}  --- failed log ({name}) ---");
            if !log.content.is_empty() {
                for line in sanitize_multiline(&log.content).lines() {
                    let _ = writeln!(out, "{indent}  {line}");
                }
            }
            if log.truncated {
                let _ = writeln!(
                    out,
                    "{indent}  {}",
                    style.dim(&format!(
                        "... [truncated: showing {} of {} bytes]",
                        log.returned_bytes, log.original_bytes
                    ))
                );
            }
        }
    }
}

fn write_check_with_log_json<S: JsonSink>(obj: &mut JsonObject<'_, S>, item: &CheckWithLog) {
    obj.field_str("name", &item.check.name);
    obj.field_str("state", &item.check.state);
    obj.field_str("bucket", &item.check.bucket);
    obj.field_str("url", &item.check.url);
    obj.field_opt_str("job_id", item.check.job_id.as_deref());
    obj.field_opt_str("run_id", item.check.run_id.as_deref());
    if let Some(log) = &item.log {
        obj.field_object("failed_log", |f| {
            f.field_str("content", &log.content);
            f.field_bool("truncated", log.truncated);
            f.field_u64("original_bytes", log.original_bytes as u64);
            f.field_u64("returned_bytes", log.returned_bytes as u64);
            f.field_opt_str("error", log.error.as_deref());
        });
    }
}

impl clap::Args for PrChecksArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").conflicts_with("stack").help("Pull request or merge request number (inferred from current branch when omitted; conflicts with `--stack`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("stack").long("stack").conflicts_with("number").help("Aggregate CI checks for every branch in the local stack in bottom-to-top order"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("base").long("base").value_name("BRANCH").requires("stack").help("Override the trunk / base branch for `--stack` (defaults to remote trunk or `main`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("watch")
                .long("watch")
                .help("Poll until no checks remain in the `pending` bucket or `--timeout` expires"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("interval").long("interval").value_name("SECONDS").default_value({ static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new(); DEFAULT.get_or_init(|| (DEFAULT_WATCH_INTERVAL_SECS).to_string()).as_str() }).help("Polling interval in seconds when `--watch` is enabled (minimum 1s, default 10s)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("timeout")
                .long("timeout")
                .value_name("SECONDS")
                .default_value({
                    static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    DEFAULT
                        .get_or_init(|| (DEFAULT_WATCH_TIMEOUT_SECS).to_string())
                        .as_str()
                })
                .help("Maximum wait time in seconds when `--watch` is enabled (default 1800s)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("fail_fast")
                .long("fail-fast")
                .help("Stop watching immediately as soon as any check fails (used with `--watch`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("required")
                .long("required")
                .help("Only show and evaluate required checks"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("failed_logs")
                .long("failed-logs")
                .help("Fetch bounded failure logs for checks in the `fail` bucket"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("max_log_bytes").long("max-log-bytes").value_name("BYTES").default_value({ static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new(); DEFAULT.get_or_init(|| (DEFAULT_MAX_LOG_BYTES).to_string()).as_str() }).help("Maximum bytes of failure log output retained per failing check (default 16384)"));
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrChecksArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            stack: pqvcs_cli_runtime::cli_args::take_flag(matches, "stack"),
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            watch: pqvcs_cli_runtime::cli_args::take_flag(matches, "watch"),
            interval: pqvcs_cli_runtime::cli_args::take_req(matches, "interval")?,
            timeout: pqvcs_cli_runtime::cli_args::take_req(matches, "timeout")?,
            fail_fast: pqvcs_cli_runtime::cli_args::take_flag(matches, "fail_fast"),
            required: pqvcs_cli_runtime::cli_args::take_flag(matches, "required"),
            failed_logs: pqvcs_cli_runtime::cli_args::take_flag(matches, "failed_logs"),
            max_log_bytes: pqvcs_cli_runtime::cli_args::take_req(matches, "max_log_bytes")?,
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
