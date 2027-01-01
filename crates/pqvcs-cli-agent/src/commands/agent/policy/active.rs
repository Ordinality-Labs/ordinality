//! Active-run `DelegationRecord` guardrail inspection and read-only
//! `--check-path` evaluation for `ord agent policy`.

use std::fmt::Write as _;

use pqvcs_cli_engine::blast_radius::{
    format_remaining_ttl, measure_live_blast_radius, BlastRadiusHeadroom, BlastRadiusMeasurement,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::identity::scope_covers_path;
use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope};
use pqvcs_kernel::KernelError;

use crate::commands::agent::metadata::read_run_metadata;
use crate::commands::agent::scope::{
    build_delegation_patterns, delegation_scope_patterns, normalize_scope_pattern, uncovered_paths,
};
use crate::commands::undo::active_agent_run_bytes;
use crate::commands::{open_index_read_only, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, JsonObject, JsonSink};
use crate::keys::{read_delegation, AGENT_ON_SCOPE_VIOLATION_VAR, LOCAL_WORKLOAD_PREFIX};
use crate::prefs::{
    BlastRadiusBudget, ScopeViolationAction, AGENT_MAX_BYTES_VAR, AGENT_MAX_FILES_VAR,
    AGENT_MAX_LINES_VAR,
};
use crate::repo::LockMode;
use crate::term::Style;

use super::ResolvedAgentPolicy;

/// Read-only verdict for a single `--check-path` candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PathCheckVerdict {
    pub(super) path: Vec<u8>,
    pub(super) allowed: bool,
    pub(super) reason: &'static str,
}

/// Live guardrails extracted from an active agent run's signed [`DelegationRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ActiveRunPolicy {
    pub(super) run_id: String,
    pub(super) workload: Vec<u8>,
    pub(super) name: Vec<u8>,
    pub(super) not_before_ms: u64,
    pub(super) expiry_ms: u64,
    pub(super) remaining_ttl_ms: u64,
    pub(super) expired: bool,
    pub(super) on_scope_violation: ScopeViolationAction,
    pub(super) on_scope_violation_source: &'static str,
    pub(super) sandbox_mode: Option<String>,
    pub(super) sandbox_backend: Option<String>,
    pub(super) network_policy: Option<String>,
    pub(super) max_files: Option<u64>,
    pub(super) max_files_source: &'static str,
    pub(super) max_lines: Option<u64>,
    pub(super) max_lines_source: &'static str,
    pub(super) max_bytes: Option<u64>,
    pub(super) max_bytes_source: &'static str,
    pub(super) usage: BlastRadiusMeasurement,
    pub(super) headroom: BlastRadiusHeadroom,
    pub(super) exceeded: bool,
    pub(super) scope: Vec<Vec<u8>>,
    pub(super) deny_paths: Vec<Vec<u8>>,
}

pub(super) fn resolve_active_run_policy_from_record(
    run: &[u8; 16],
    record: &DelegationRecord,
    repository: &[u8],
    now_ms: u64,
    on_scope_violation_env: Option<&str>,
    budget: BlastRadiusBudget,
    usage: BlastRadiusMeasurement,
) -> ActiveRunPolicy {
    let (scope, deny_paths) = delegation_scope_patterns(record, repository);
    let expired = now_ms > record.expiry;
    let remaining_ttl_ms = record.expiry.saturating_sub(now_ms);
    let (on_scope_violation, on_scope_violation_source) =
        match on_scope_violation_env.and_then(ScopeViolationAction::parse) {
            Some(action) => (action, "active_run"),
            None => (ScopeViolationAction::DEFAULT, "default"),
        };
    let source_for = |opt: Option<u64>| {
        if opt.is_some() {
            "active_run"
        } else {
            "default"
        }
    };
    let name = record
        .workload
        .strip_prefix(LOCAL_WORKLOAD_PREFIX)
        .unwrap_or(&record.workload)
        .to_vec();
    let headroom = usage.headroom(budget);
    let exceeded = usage.exceeds(budget);
    ActiveRunPolicy {
        run_id: hex::encode(run),
        workload: record.workload.clone(),
        name,
        not_before_ms: record.not_before,
        expiry_ms: record.expiry,
        remaining_ttl_ms,
        expired,
        on_scope_violation,
        on_scope_violation_source,
        sandbox_mode: None,
        sandbox_backend: None,
        network_policy: None,
        max_files: budget.max_files,
        max_files_source: source_for(budget.max_files),
        max_lines: budget.max_lines,
        max_lines_source: source_for(budget.max_lines),
        max_bytes: budget.max_bytes,
        max_bytes_source: source_for(budget.max_bytes),
        usage,
        headroom,
        exceeded,
        scope,
        deny_paths,
    }
}

fn normalize_check_paths(raw_paths: &[String]) -> Result<Vec<Vec<u8>>, CliError> {
    let mut normalized = Vec::with_capacity(raw_paths.len());
    for raw in raw_paths {
        normalized.push(normalize_scope_pattern(raw)?);
    }
    Ok(normalized)
}

pub(super) fn evaluate_active_paths(
    record: &DelegationRecord,
    repository: &[u8],
    now_ms: u64,
    raw_paths: &[String],
) -> Result<Vec<PathCheckVerdict>, CliError> {
    if raw_paths.is_empty() {
        return Ok(Vec::new());
    }
    let normalized = normalize_check_paths(raw_paths)?;
    let expired = now_ms > record.expiry;
    let outside_window = now_ms < record.not_before || expired;
    if outside_window {
        let reason = if expired {
            "delegation_expired"
        } else {
            "outside_delegation_window"
        };
        return Ok(normalized
            .into_iter()
            .map(|path| PathCheckVerdict {
                path,
                allowed: false,
                reason,
            })
            .collect());
    }
    let uncovered = uncovered_paths(record, repository, ActionType::Land, &normalized);
    Ok(normalized
        .into_iter()
        .map(|path| {
            let allowed = !uncovered.contains(&path);
            PathCheckVerdict {
                path,
                allowed,
                reason: if allowed { "allowed" } else { "out_of_scope" },
            }
        })
        .collect())
}

pub(super) fn evaluate_static_paths(
    policy: &ResolvedAgentPolicy,
    raw_paths: &[String],
) -> Result<Vec<PathCheckVerdict>, CliError> {
    if raw_paths.is_empty() {
        return Ok(Vec::new());
    }
    let normalized = normalize_check_paths(raw_paths)?;
    let patterns = build_delegation_patterns(&policy.scope, &policy.deny_paths())?;
    let scope = DelegationScope {
        repository: Vec::new(),
        patterns,
        actions: vec![ActionType::Land],
    };
    Ok(normalized
        .into_iter()
        .map(|path| {
            let allowed = scope_covers_path(&scope, &path);
            PathCheckVerdict {
                path,
                allowed,
                reason: if allowed { "allowed" } else { "out_of_scope" },
            }
        })
        .collect())
}

pub(super) fn write_path_checks_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    path_checks: &[PathCheckVerdict],
) {
    if path_checks.is_empty() {
        return;
    }
    obj.field_array("path_checks", |arr| {
        for check in path_checks {
            let path_esc = crate::display::escape_cow(&check.path);
            arr.object(|item| {
                item.field_str("path", &path_esc);
                item.field_bool("allowed", check.allowed);
                item.field_str("reason", check.reason);
            });
        }
    });
}

pub(super) fn write_path_checks_text(
    out: &mut String,
    path_checks: &[PathCheckVerdict],
    style: Style,
) {
    if path_checks.is_empty() {
        return;
    }
    let _ = writeln!(out, "{}", style.header("path_checks:"));
    for check in path_checks {
        let path_str = escape(&check.path);
        if check.allowed {
            let _ = writeln!(out, "  {}  {path_str}", style.added("allow"));
        } else {
            let _ = writeln!(
                out,
                "  {}   {path_str}  {}",
                style.deleted("deny"),
                style.dim(&format!("({})", check.reason)),
            );
        }
    }
}

pub(super) fn run_active_agent_policy(
    check_paths: &[String],
    ctx: &RunContext,
) -> Result<(), CliError> {
    let run = active_agent_run_bytes(ctx)?
        .ok_or(CliError::AgentEnv("ORD_AGENT_RUN is missing or empty"))?;
    let repo = ctx.open_repo(LockMode::Read)?;
    let signed = read_delegation(&repo, &run)?;
    let record = signed.decode_record().map_err(KernelError::from)?;
    let now_ms = SystemClock.now();
    let on_scope_violation_env = pqvcs_cli_core::env::var(AGENT_ON_SCOPE_VIOLATION_VAR).ok();
    let meta = read_run_metadata(&repo, &run);
    let parse_env_u64 = |var: &str| {
        pqvcs_cli_core::env::var(var)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&n| n > 0)
    };
    let budget = BlastRadiusBudget {
        max_files: parse_env_u64(AGENT_MAX_FILES_VAR).or(meta.max_files),
        max_lines: parse_env_u64(AGENT_MAX_LINES_VAR).or(meta.max_lines),
        max_bytes: parse_env_u64(AGENT_MAX_BYTES_VAR).or(meta.max_bytes),
    };
    let idx = open_index_read_only(&repo)?;
    let usage = measure_live_blast_radius(&repo, &idx)?;
    let mut active = resolve_active_run_policy_from_record(
        &run,
        &record,
        &repo.config().repository,
        now_ms,
        on_scope_violation_env.as_deref(),
        budget,
        usage,
    );
    active.sandbox_mode = meta.sandbox_mode;
    active.sandbox_backend = meta.sandbox_backend;
    active.network_policy = meta.network_policy;
    let path_checks =
        evaluate_active_paths(&record, &repo.config().repository, now_ms, check_paths)?;
    print_active_run_policy(&active, &path_checks, ctx)
}

fn print_active_run_policy(
    active: &ActiveRunPolicy,
    path_checks: &[PathCheckVerdict],
    ctx: &RunContext,
) -> Result<(), CliError> {
    let remaining_ttl_str = format_remaining_ttl(active.remaining_ttl_ms);
    if ctx.is_json() {
        let workload = crate::display::escape_cow(&active.workload);
        let name = crate::display::escape_cow(&active.name);
        return json::print_success_stream(ctx, "agent policy", |w| {
            w.object(|obj| {
                obj.field_bool("active_run", true);
                obj.field_str("run_id", &active.run_id);
                obj.field_str("workload", &workload);
                obj.field_str("name", &name);
                obj.field_u64("not_before_ms", active.not_before_ms);
                obj.field_u64("expiry_ms", active.expiry_ms);
                obj.field_str("remaining_ttl", &remaining_ttl_str);
                obj.field_u64("remaining_ttl_ms", active.remaining_ttl_ms);
                obj.field_bool("expired", active.expired);
                obj.field_str("on_scope_violation", active.on_scope_violation.as_str());
                obj.field_str(
                    "on_scope_violation_source",
                    active.on_scope_violation_source,
                );
                obj.field_opt_str("sandbox", active.sandbox_mode.as_deref());
                obj.field_opt_str("sandbox_backend", active.sandbox_backend.as_deref());
                obj.field_opt_str("network", active.network_policy.as_deref());
                obj.field_opt_u64("max_files", active.max_files);
                obj.field_str("max_files_source", active.max_files_source);
                obj.field_opt_u64("max_lines", active.max_lines);
                obj.field_str("max_lines_source", active.max_lines_source);
                obj.field_opt_u64("max_bytes", active.max_bytes);
                obj.field_str("max_bytes_source", active.max_bytes_source);
                obj.field_object("usage", |u| {
                    u.field_u64("files", active.usage.files);
                    u.field_u64("lines", active.usage.lines);
                    u.field_u64("bytes", active.usage.bytes);
                });
                obj.field_object("headroom", |h| {
                    h.field_opt_u64("files", active.headroom.files);
                    h.field_opt_u64("lines", active.headroom.lines);
                    h.field_opt_u64("bytes", active.headroom.bytes);
                });
                obj.field_bool("exceeded", active.exceeded);
                obj.field_array("scope", |arr| {
                    for p in &active.scope {
                        let p_esc = crate::display::escape_cow(p);
                        arr.str(&p_esc);
                    }
                });
                obj.field_array("deny_paths", |arr| {
                    for p in &active.deny_paths {
                        let p_esc = crate::display::escape_cow(p);
                        arr.str(&p_esc);
                    }
                });
                write_path_checks_json(obj, path_checks);
            });
        });
    }

    let style = ctx.presentation().style();
    let mut out = String::new();
    let _ = writeln!(out, "{}  true", style.header("active_run:"));
    let _ = writeln!(out, "{}         {}", style.header("run:"), active.run_id);
    let _ = writeln!(
        out,
        "{}    {}",
        style.header("workload:"),
        escape(&active.workload),
    );
    let _ = writeln!(
        out,
        "{}        {}",
        style.header("name:"),
        escape(&active.name),
    );
    if active.expired {
        let _ = writeln!(
            out,
            "{}  {}  {}",
            style.header("remaining_ttl:"),
            remaining_ttl_str,
            style.deleted("(expired)"),
        );
    } else {
        let _ = writeln!(
            out,
            "{}  {}",
            style.header("remaining_ttl:"),
            remaining_ttl_str,
        );
    }
    let _ = writeln!(
        out,
        "{}     {}",
        style.header("expired:"),
        if active.expired { "true" } else { "false" },
    );
    let _ = writeln!(
        out,
        "{}  {}  {}",
        style.header("on_scope_violation:"),
        active.on_scope_violation.as_str(),
        style.dim(&format!("({})", active.on_scope_violation_source)),
    );
    if let Some(ref mode) = active.sandbox_mode {
        let backend_suffix = active
            .sandbox_backend
            .as_deref()
            .map_or_else(String::new, |b| {
                format!("  {}", style.dim(&format!("({b})")))
            });
        let _ = writeln!(
            out,
            "{}     {}{backend_suffix}",
            style.header("sandbox:"),
            escape(mode.as_bytes()),
        );
    }
    if let Some(ref net) = active.network_policy {
        let _ = writeln!(
            out,
            "{}     {}",
            style.header("network:"),
            escape(net.as_bytes()),
        );
    }
    let max_files_text = active
        .max_files
        .map_or_else(|| style.dim("(unbounded)"), |n| n.to_string());
    let _ = writeln!(
        out,
        "{}  {max_files_text}  {}",
        style.header("max_files:"),
        style.dim(&format!("({})", active.max_files_source)),
    );
    let max_lines_text = active
        .max_lines
        .map_or_else(|| style.dim("(unbounded)"), |n| n.to_string());
    let _ = writeln!(
        out,
        "{}  {max_lines_text}  {}",
        style.header("max_lines:"),
        style.dim(&format!("({})", active.max_lines_source)),
    );
    let max_bytes_text = active
        .max_bytes
        .map_or_else(|| style.dim("(unbounded)"), |n| n.to_string());
    let _ = writeln!(
        out,
        "{}  {max_bytes_text}  {}",
        style.header("max_bytes:"),
        style.dim(&format!("({})", active.max_bytes_source)),
    );
    let usage_suffix = if active.exceeded {
        format!("  {}", style.deleted("(EXCEEDED)"))
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "{}      {} files, {} lines, {} bytes{usage_suffix}",
        style.header("usage:"),
        active.usage.files,
        active.usage.lines,
        active.usage.bytes,
    );
    let fmt_headroom =
        |opt: Option<u64>| opt.map_or_else(|| style.dim("(unbounded)"), |n| n.to_string());
    let _ = writeln!(
        out,
        "{}   files={}, lines={}, bytes={}",
        style.header("headroom:"),
        fmt_headroom(active.headroom.files),
        fmt_headroom(active.headroom.lines),
        fmt_headroom(active.headroom.bytes),
    );
    let _ = writeln!(
        out,
        "{}   {}",
        style.header("exceeded:"),
        if active.exceeded { "true" } else { "false" },
    );
    let scope_text = if active.scope.is_empty() {
        style.dim("(none)")
    } else {
        active
            .scope
            .iter()
            .map(|p| escape(p))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(out, "{}       {scope_text}", style.header("scope:"));
    let deny_text = if active.deny_paths.is_empty() {
        style.dim("(none)")
    } else {
        active
            .deny_paths
            .iter()
            .map(|p| escape(p))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(out, "{}        {deny_text}", style.header("deny:"));
    write_path_checks_text(&mut out, path_checks, style);
    crate::commands::log::print(&out, ctx)
}
