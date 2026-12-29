//! `ord doctor [--strict] [--fix [--dry-run] [--yes]] [--json]`: diagnostics
//! for local environment, device key store, preferences, Git binary/colocation,
//! repository health, and stranded local work across all seven M9b R13 orphan
//! classes (SCRUM-333), with optional guarded auto-repair (`--fix`).
//!
//! Default `ord doctor` is strictly read-only: when inside a repository, it
//! opens it via [`Repo::open_read_only_nonblocking`], opens the operation index
//! read-only, scans unsaved working-copy edits through an ephemeral
//! `ScanOverlayStore`, and never mutates `.ord` or blocks behind an active
//! writer.

mod repair;

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel_store::PackIndexIssue;

use self::repair::RepairSummary;
use super::bridge_config::{inspect_bridge_config, BridgeConfigInspection};
use super::orphan::{self, OrphanClass, OrphanReport, WorkingCopyMetadataStatus};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::json::{self, Json};
use crate::keys::ensure_key_store_outside_repo;
use crate::prefs::{global_preferences_path, LayeredPreferences, PrefKey};
use crate::repo::{LockProbeStatus, Repo};
use crate::term::Style;
use pqvcs_cli_runtime::term::ProgressReporter;

/// Payload schema identifier inside the `ordinality.cli.v1` envelope.
pub(crate) const DOCTOR_PAYLOAD_SCHEMA: &str = "ordinality.doctor.v1";

/// Arguments of `ord doctor`.
#[derive(Debug, Default, Args)]
pub struct DoctorArgs {
    /// Exit with status 1 if any check error or orphan item is found.
    #[arg(long)]
    strict: bool,
    /// Automatically repair safe, deterministic lock and workspace metadata issues.
    #[arg(long)]
    fix: bool,
    /// Preview planned `ord doctor --fix` actions without modifying `.ord/` or `.git/`.
    #[arg(short = 'n', long, requires = "fix")]
    dry_run: bool,
    /// Apply `ord doctor --fix` without asking for interactive confirmation.
    #[arg(long, requires = "fix")]
    yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckStatus {
    Ok,
    Warn,
    Error,
    Info,
}

impl CheckStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Info => "info",
        }
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DoctorCheck {
    pub(crate) name: &'static str,
    pub(crate) status: CheckStatus,
    pub(crate) message: String,
}

/// Strictly read-only, non-blocking diagnostic snapshot shared by `ord doctor`
/// and `ord bugreport`.
pub(crate) struct DoctorSnapshot {
    pub(crate) in_repository: bool,
    pub(crate) checks: Vec<DoctorCheck>,
    pub(crate) orphan_report: Option<OrphanReport>,
    pub(crate) lock_status: Option<LockProbeStatus>,
    pub(crate) git_version: Option<String>,
    pub(crate) git_unavailable: Option<&'static str>,
    pub(crate) opened_repo: Option<Repo>,
    pub(crate) repo_open_error: Option<String>,
    pub(crate) pack_index_issues: Vec<PackIndexIssue>,
    pub(crate) bridge_config: Option<BridgeConfigInspection>,
}

/// Collects strictly read-only, non-blocking environment and repository
/// diagnostics via [`Repo::open_read_only_nonblocking`].
pub(crate) fn collect_diagnostics(
    ctx: &RunContext,
    mut progress: Option<&mut ProgressReporter<'_>>,
) -> DoctorSnapshot {
    let presentation = ctx.presentation();
    let work_dir = ctx.repo_dir();
    if presentation.is_verbose() {
        if let Some(p) = progress.as_deref_mut() {
            p.clear();
        }
        presentation.verbose(&format!(
            "running doctor in {}",
            escape(work_dir.as_os_str().as_encoded_bytes())
        ));
    }

    let mut checks = Vec::with_capacity(4);

    // 1. Device key store check.
    if let Some(p) = progress.as_deref_mut() {
        p.phase("checking device key store...");
    }
    let key_store = match ctx.key_store() {
        Ok(store) => {
            let dir_display = escape(store.dir().as_os_str().as_encoded_bytes());
            match fs::metadata(store.dir()) {
                Ok(meta) if meta.is_dir() => {
                    checks.push(DoctorCheck {
                        name: "keystore",
                        status: CheckStatus::Ok,
                        message: format!("device key store directory ready at {dir_display}"),
                    });
                    Some(store)
                }
                Ok(_) => {
                    checks.push(DoctorCheck {
                        name: "keystore",
                        status: CheckStatus::Error,
                        message: format!("device key store path is not a directory: {dir_display}"),
                    });
                    None
                }
                Err(_) => {
                    checks.push(DoctorCheck {
                        name: "keystore",
                        status: CheckStatus::Ok,
                        message: format!(
                            "device key store path {dir_display} (will be created on first init)"
                        ),
                    });
                    Some(store)
                }
            }
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "keystore",
                status: CheckStatus::Error,
                message: err.to_string(),
            });
            None
        }
    };

    // 2. Repository discovery, read-only health check, and M9b R13 orphan scan.
    let mut in_repository = false;
    let mut discovered_repo_dir: Option<PathBuf> = None;
    let mut opened_repo: Option<Repo> = None;
    let mut orphan_report: Option<OrphanReport> = None;
    let mut lock_status_out: Option<LockProbeStatus> = None;
    let mut repo_open_error: Option<String> = None;
    let mut pack_index_issues: Vec<PackIndexIssue> = Vec::new();
    let mut bridge_config: Option<BridgeConfigInspection> = None;

    if let Some(p) = progress.as_deref_mut() {
        p.phase("opening repository...");
    }
    match Repo::open_read_only_nonblocking(work_dir) {
        Err(CliError::NoRepository) => {
            checks.push(DoctorCheck {
                name: "repository",
                status: CheckStatus::Info,
                message: "not inside an ord repository".to_owned(),
            });
        }
        Ok((repo, lock_status)) => {
            in_repository = true;
            lock_status_out = Some(lock_status);
            discovered_repo_dir = Some(repo.dir().to_path_buf());
            let root_display = escape(repo.root().as_os_str().as_encoded_bytes());
            let key_outside = match &key_store {
                Some(store) => ensure_key_store_outside_repo(repo.root(), store).map(|_| ()),
                None => Ok(()),
            };
            match (key_outside, super::open_index_read_only_uncached(&repo)) {
                (Err(err), _) => {
                    checks.push(DoctorCheck {
                        name: "repository",
                        status: CheckStatus::Error,
                        message: format!("repository at {root_display}: {err}"),
                    });
                }
                (Ok(()), Err(err)) => {
                    let message = if matches!(err, CliError::Kernel(KernelError::Corrupt { .. })) {
                        format!(
                            "repository at {root_display}: {err}; run 'ord verify --repair --dry-run' or 'ord verify --repair'"
                        )
                    } else {
                        format!("repository at {root_display}: {err}")
                    };
                    checks.push(DoctorCheck {
                        name: "repository",
                        status: CheckStatus::Error,
                        message,
                    });
                }
                (Ok(()), Ok(idx)) => match idx.ops().first() {
                    None => {
                        checks.push(DoctorCheck {
                            name: "repository",
                            status: CheckStatus::Error,
                            message: format!(
                                "repository at {root_display}: operation log is empty (missing INIT operation); run 'ord verify --repair --dry-run' or 'ord verify --repair'"
                            ),
                        });
                    }
                    Some(first) if first.op_type != op_type::INIT => {
                        checks.push(DoctorCheck {
                            name: "repository",
                            status: CheckStatus::Error,
                            message: format!(
                                "repository at {root_display}: first operation in log is not INIT; run 'ord verify --repair --dry-run' or 'ord verify --repair'"
                            ),
                        });
                    }
                    Some(_) => {
                        bridge_config = Some(inspect_bridge_config(&repo, Some(&idx)));
                        let profile = match repo.config().profile {
                            Profile::Default => "default",
                            Profile::Strict => "strict",
                        };
                        let hash = repo.config().hash.name();
                        let ops = idx.ops().len();
                        let pack_check_ok = match repo.store().inspect_pack_indexes() {
                            Ok(issues) if issues.is_empty() => true,
                            Ok(issues) => {
                                let details: Vec<String> = issues
                                    .iter()
                                    .map(super::verify_repair_pack::format_pack_issue)
                                    .collect();
                                checks.push(DoctorCheck {
                                    name: "repository",
                                    status: CheckStatus::Error,
                                    message: format!(
                                        "pack index issue(s) detected at {root_display} (profile={profile}, hash={hash}, ops={ops})"
                                    ),
                                });
                                checks.push(DoctorCheck {
                                    name: "pack_indexes",
                                    status: CheckStatus::Error,
                                    message: format!(
                                        "{}; run 'ord doctor --fix --dry-run' or 'ord doctor --fix --yes' (or 'ord verify --repair') to rebuild pack index(es)",
                                        details.join("; ")
                                    ),
                                });
                                pack_index_issues = issues;
                                false
                            }
                            Err(err) => {
                                checks.push(DoctorCheck {
                                    name: "repository",
                                    status: CheckStatus::Error,
                                    message: format!(
                                        "pack index inspection failed at {root_display} (profile={profile}, hash={hash}, ops={ops})"
                                    ),
                                });
                                checks.push(DoctorCheck {
                                    name: "pack_indexes",
                                    status: CheckStatus::Error,
                                    message: err.to_string(),
                                });
                                false
                            }
                        };
                        if pack_check_ok {
                            checks.push(DoctorCheck {
                                name: "repository",
                                status: CheckStatus::Ok,
                                message: format!(
                                    "healthy at {root_display} (profile={profile}, hash={hash}, ops={ops})"
                                ),
                            });
                        }
                        match orphan::scan_repo(&repo, &idx, lock_status, progress.as_deref_mut()) {
                            Ok(report) => {
                                match &report.metadata_status {
                                    WorkingCopyMetadataStatus::Ok => {}
                                    WorkingCopyMetadataStatus::Warn(msg) => {
                                        checks.push(DoctorCheck {
                                            name: "working_copy_cache",
                                            status: CheckStatus::Warn,
                                            message: format!(
                                                "{msg}; will compact automatically on next save, or run 'ord verify --repair'"
                                            ),
                                        });
                                    }
                                    WorkingCopyMetadataStatus::Error(msg) => {
                                        checks.push(DoctorCheck {
                                            name: "working_copy_cache",
                                            status: CheckStatus::Error,
                                            message: format!(
                                                "{msg}; run 'ord verify --repair --dry-run' or 'ord verify --repair'"
                                            ),
                                        });
                                    }
                                }
                                orphan_report = Some(report);
                            }
                            Err(CliError::Kernel(KernelError::PackIndex { path, reason })) => {
                                if pack_index_issues.is_empty() {
                                    checks.push(DoctorCheck {
                                        name: "pack_indexes",
                                        status: CheckStatus::Error,
                                        message: format!(
                                            "corrupt pack index {}: {reason}; run 'ord doctor --fix' or 'ord verify --repair'",
                                            escape(path.as_os_str().as_encoded_bytes())
                                        ),
                                    });
                                }
                            }
                            Err(CliError::Kernel(KernelError::NotFound(_)))
                                if !pack_index_issues.is_empty() => {}
                            Err(CliError::GitData(_)) => {}
                            Err(err) => {
                                checks.push(DoctorCheck {
                                    name: "working_copy_cache",
                                    status: CheckStatus::Error,
                                    message: format!(
                                        "{err}; run 'ord verify --repair --dry-run' or 'ord verify --repair'"
                                    ),
                                });
                            }
                        }
                    }
                },
            }
            if bridge_config.is_none() {
                bridge_config = Some(inspect_bridge_config(&repo, None));
            }
            opened_repo = Some(repo);
        }
        Err(err) => {
            in_repository = true;
            let err_text = err.to_string();
            repo_open_error = Some(err_text.clone());
            checks.push(DoctorCheck {
                name: "repository",
                status: CheckStatus::Error,
                message: err_text,
            });
        }
    }

    // 3. Preferences check.
    if presentation.is_verbose()
        && let Ok(path) = global_preferences_path()
    {
        if let Some(p) = progress.as_deref_mut() {
            p.clear();
        }
        presentation.verbose(&format!(
            "global preferences path: {}",
            escape(path.as_os_str().as_encoded_bytes())
        ));
    }
    if let Some(p) = progress.as_deref_mut() {
        p.phase("loading preferences...");
    }
    match LayeredPreferences::load(discovered_repo_dir.as_deref()) {
        Ok(layered) => {
            let count = layered.effective_entries().len();
            let has_name = layered.configured_get(&PrefKey::UserName).is_some();
            let has_email = layered.configured_get(&PrefKey::UserEmail).is_some();
            let identity = match (has_name, has_email) {
                (true, true) => "user.name and user.email configured",
                (true, false) => "user.name configured, user.email unset",
                (false, true) => "user.name unset, user.email configured",
                (false, false) => "user.name and user.email unset",
            };
            checks.push(DoctorCheck {
                name: "preferences",
                status: CheckStatus::Ok,
                message: format!("valid ({count} configured entries; {identity})"),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "preferences",
                status: CheckStatus::Error,
                message: err.to_string(),
            });
        }
    }

    // 4. Git binary and colocation check.
    if let Some(p) = progress {
        p.phase("probing git installation...");
    }
    let git_search_dir = opened_repo.as_ref().map_or(work_dir, |repo| repo.root());
    let mut git_version = None;
    let mut git_unavailable = None;
    match Git::find(git_search_dir) {
        Ok(git) => {
            let (major, minor, patch) = git.version();
            let ver = format!("{major}.{minor}.{patch}");
            let (status, message) = match &bridge_config {
                Some(BridgeConfigInspection::Valid(_)) => (
                    CheckStatus::Ok,
                    format!("Git {ver} available; colocation active"),
                ),
                Some(BridgeConfigInspection::Absent) => (
                    CheckStatus::Ok,
                    format!("Git {ver} available; colocation inactive"),
                ),
                Some(BridgeConfigInspection::Repairable(info)) => (
                    CheckStatus::Error,
                    format!(
                        "Git {ver} available; invalid bridge config ({}); run 'ord doctor --fix' or 'ord verify --repair'",
                        info.reason
                    ),
                ),
                Some(BridgeConfigInspection::Unrepairable(info)) => (
                    CheckStatus::Error,
                    format!(
                        "Git {ver} available; invalid bridge config ({}): {}; {}",
                        info.read_error, info.refusal_reason, info.next
                    ),
                ),
                None => (CheckStatus::Ok, format!("Git {ver} available")),
            };
            git_version = Some(ver);
            checks.push(DoctorCheck {
                name: "git",
                status,
                message,
            });
        }
        Err(unavailable) => {
            git_unavailable = Some(unavailable.0);
            let (status, message) = match &bridge_config {
                Some(BridgeConfigInspection::Valid(_)) => (
                    CheckStatus::Warn,
                    format!("Git unavailable ({}); colocation is enabled", unavailable.0),
                ),
                Some(BridgeConfigInspection::Repairable(info)) => (
                    CheckStatus::Error,
                    format!(
                        "Git unavailable ({}); invalid bridge config ({}); run 'ord doctor --fix' or 'ord verify --repair'",
                        unavailable.0, info.reason
                    ),
                ),
                Some(BridgeConfigInspection::Unrepairable(info)) => (
                    CheckStatus::Error,
                    format!(
                        "Git unavailable ({}); invalid bridge config ({}): {}; {}",
                        unavailable.0, info.read_error, info.refusal_reason, info.next
                    ),
                ),
                Some(BridgeConfigInspection::Absent) | None => (
                    CheckStatus::Warn,
                    format!("Git unavailable ({})", unavailable.0),
                ),
            };
            checks.push(DoctorCheck {
                name: "git",
                status,
                message,
            });
        }
    }

    DoctorSnapshot {
        in_repository,
        checks,
        orphan_report,
        lock_status: lock_status_out,
        git_version,
        git_unavailable,
        opened_repo,
        repo_open_error,
        pack_index_issues,
        bridge_config,
    }
}

/// Runs `ord doctor` in strictly read-only, non-blocking mode by default, or
/// performs guarded auto-repair when `--fix` is passed.
pub fn doctor(args: &DoctorArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.fix {
        return repair::run_fix(args, ctx);
    }
    let mut progress = ProgressReporter::new(ctx);
    let snapshot = collect_diagnostics(ctx, Some(&mut progress));
    progress.finish();
    emit_report(ctx, &snapshot, None, args.strict)
}

fn emit_report(
    ctx: &RunContext,
    snapshot: &DoctorSnapshot,
    repair_summary: Option<&RepairSummary>,
    strict: bool,
) -> Result<(), CliError> {
    let checks = &snapshot.checks;
    let orphan_report = snapshot.orphan_report.as_ref();
    let env_healthy = !checks.iter().any(|c| c.status == CheckStatus::Error);
    let healthy = env_healthy && orphan_report.is_none_or(OrphanReport::is_clean);
    let should_fail = !env_healthy || (strict && !healthy);
    if ctx.is_json() {
        let items: Vec<Json> = checks
            .iter()
            .map(|c| {
                Json::Object(vec![
                    ("name", Json::text(c.name)),
                    ("status", Json::text(c.status.as_str())),
                    ("message", Json::text(c.message.clone())),
                ])
            })
            .collect();
        let mut fields = match orphan_report {
            Some(report) => {
                let root_display = escape(report.root.as_os_str().as_encoded_bytes());
                vec![
                    ("schema", Json::text(DOCTOR_PAYLOAD_SCHEMA)),
                    ("healthy", Json::Bool(healthy)),
                    ("in_repository", Json::Bool(true)),
                    ("blocking_gc", Json::Bool(report.has_blocking_items())),
                    ("root", Json::text(&root_display)),
                    ("colocated", Json::Bool(report.colocated)),
                    ("counts", orphan_counts_json(report)),
                    (
                        "orphans",
                        Json::Array(report.items.iter().map(|i| i.to_json()).collect()),
                    ),
                    ("checks", Json::Array(items)),
                ]
            }
            None => vec![
                ("schema", Json::text(DOCTOR_PAYLOAD_SCHEMA)),
                ("healthy", Json::Bool(healthy)),
                ("in_repository", Json::Bool(snapshot.in_repository)),
                ("blocking_gc", Json::Bool(false)),
                ("orphans", Json::Array(Vec::new())),
                ("checks", Json::Array(items)),
            ],
        };
        fields.push((
            "git_version",
            Json::opt_text(snapshot.git_version.as_deref()),
        ));
        if let Some(summary) = repair_summary {
            fields.push(("repair", summary.to_json()));
        }
        ctx.print_stdout(&json::success("doctor", Json::Object(fields)))?;
        return if should_fail {
            Err(CliError::DoctorExit { exit_code: 1 })
        } else {
            Ok(())
        };
    }

    let presentation = ctx.presentation();
    let style = presentation.style();
    let mut out = String::new();
    if let Some(summary) = repair_summary {
        out.push_str(&summary.render_human());
    }
    let repaired_count = repair_summary.map_or(0, RepairSummary::repaired_count);
    if let Some(report) = orphan_report {
        out.push_str(&render(report, env_healthy, repaired_count, style));
    } else if !env_healthy {
        let _ = writeln!(
            out,
            "{} (check error(s) detected)",
            style.conflict("doctor: unhealthy")
        );
    }
    for check in checks {
        if presentation.is_quiet() && matches!(check.status, CheckStatus::Info | CheckStatus::Warn)
        {
            continue;
        }
        let tag = format!("[{}]", check.status.label());
        let styled_tag = match check.status {
            CheckStatus::Ok => style.ok(&tag),
            CheckStatus::Warn => style.warning(&tag),
            CheckStatus::Error => style.conflict(&tag),
            CheckStatus::Info => style.dim(&tag),
        };
        let _ = writeln!(
            out,
            "{styled_tag} {}: {}",
            style.header(check.name),
            check.message
        );
    }
    ctx.print_paged(&out)?;
    if should_fail {
        Err(CliError::DoctorExit { exit_code: 1 })
    } else {
        Ok(())
    }
}

fn write_inspection_banner(out: &mut String, repaired_count: usize, style: Style) {
    if repaired_count == 0 {
        let _ = writeln!(
            out,
            "{} repository inspected read-only; no files or metadata were modified",
            style.dim("kept:"),
        );
    } else {
        let _ = writeln!(
            out,
            "{} applied {repaired_count} repair(s); follow-up scan ran read-only",
            style.dim("repaired:"),
        );
    }
}

/// Renders the human-readable `ord doctor` orphan report following R11 guidance
/// (what happened, what was kept, what to do next).
pub(crate) fn render(
    report: &OrphanReport,
    env_healthy: bool,
    repaired_count: usize,
    style: Style,
) -> String {
    let mut out = String::new();
    let root_display = escape(report.root.as_os_str().as_encoded_bytes());
    let styled_root = style.path(&root_display);
    if report.is_clean() {
        if env_healthy {
            let _ = writeln!(
                out,
                "{} (0 orphan items) in {styled_root}",
                style.ok("doctor: healthy"),
            );
        } else {
            let _ = writeln!(
                out,
                "{} (check error(s) detected; 0 orphan items) in {styled_root}",
                style.conflict("doctor: unhealthy"),
            );
        }
        write_inspection_banner(&mut out, repaired_count, style);
        return out;
    }

    let total = report.items.len();
    let blocking = report.blocking_items().len();
    if env_healthy {
        let _ = writeln!(
            out,
            "{} found {total} orphan item(s) ({blocking} blocking gc) in {styled_root}",
            style.warning("doctor:"),
        );
    } else {
        let _ = writeln!(
            out,
            "{} (check error(s) detected; found {total} orphan item(s), {blocking} blocking gc) in {styled_root}",
            style.conflict("doctor: unhealthy"),
        );
    }
    write_inspection_banner(&mut out, repaired_count, style);

    for item in &report.items {
        let reachability = if item.reachable_elsewhere {
            format!(
                "reachable elsewhere ({})",
                item.reachability_locations.join(", ")
            )
        } else {
            "local-only (not reachable elsewhere)".to_owned()
        };
        let gc_note = if item.blocks_gc {
            format!(" {}", style.warning("[blocks gc]"))
        } else {
            String::new()
        };
        let class_tag = style.header(&format!("[{}]", item.class.label()));
        let styled_id = style.revision_id_unique(&item.id);
        let styled_reachability = style.dim(&format!("({reachability})"));
        let _ = writeln!(
            out,
            "  - {class_tag} {styled_id}: {} {styled_reachability}{gc_note}",
            item.summary,
        );
        let next_label = style.header("next:");
        match &item.recovery.command {
            Some(cmd) => {
                let _ = writeln!(out, "    {next_label} run '{}'", style.branch_badge(cmd));
            }
            None => {
                let _ = writeln!(out, "    {next_label} {}", item.recovery.guidance);
            }
        }
    }
    out
}

pub(crate) fn orphan_counts_json(report: &OrphanReport) -> Json {
    Json::Object(vec![
        (
            "dead_agent_run",
            Json::Number(report.count_by_class(OrphanClass::DeadAgentRun)),
        ),
        (
            "unsaved_files",
            Json::Number(report.count_by_class(OrphanClass::UnsavedFiles)),
        ),
        (
            "unpublished_revision",
            Json::Number(report.count_by_class(OrphanClass::UnpublishedRevision)),
        ),
        (
            "interrupted_checkout",
            Json::Number(report.count_by_class(OrphanClass::InterruptedCheckout)),
        ),
        (
            "interrupted_git_export",
            Json::Number(report.count_by_class(OrphanClass::InterruptedGitExport)),
        ),
        (
            "parked_git_commit",
            Json::Number(report.count_by_class(OrphanClass::ParkedGitCommit)),
        ),
        (
            "stale_lock_or_root",
            Json::Number(report.count_by_class(OrphanClass::StaleLockOrRoot)),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::{render, OrphanClass, OrphanReport, PathBuf, Style, WorkingCopyMetadataStatus};
    use crate::commands::orphan::{OrphanItem, RecoveryGuidance};

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut bytes = s.bytes().peekable();
        while let Some(b) = bytes.next() {
            if b == 0x1b && bytes.peek() == Some(&b'[') {
                bytes.next();
                for c in bytes.by_ref() {
                    if (0x40..=0x7e).contains(&c) {
                        break;
                    }
                }
            } else {
                out.push(b as char);
            }
        }
        out
    }

    #[test]
    fn render_clean_and_orphan_reports_preserve_strip_ansi_and_avoid_double_escaping() {
        let clean = OrphanReport {
            root: PathBuf::from("/tmp/repo-\x1b[31mclean"),
            colocated: false,
            items: Vec::new(),
            unsaved_paths: Vec::new(),
            metadata_status: WorkingCopyMetadataStatus::Ok,
        };
        let clean_plain = render(&clean, true, 0, Style::plain());
        let clean_colored = render(&clean, true, 0, Style::colored());
        assert!(!clean_plain.contains('\x1b'));
        assert!(clean_colored.contains('\x1b'));
        assert_eq!(strip_ansi(&clean_colored), clean_plain);
        assert!(clean_plain.contains("/tmp/repo-\\x1b[31mclean"));

        let dirty = OrphanReport {
            root: PathBuf::from("/tmp/repo"),
            colocated: true,
            items: vec![
                OrphanItem {
                    class: OrphanClass::UnsavedFiles,
                    id: "wc\\x1b[2J".to_owned(),
                    summary: "command 'save\\x1b[31m--evil'".to_owned(),
                    reachable_elsewhere: true,
                    reachability_locations: vec!["refs/heads/\\x1b[1mmain".to_owned()],
                    recovery: RecoveryGuidance::command("ord save -m 'ok\\x1b[0m'"),
                    blocks_gc: true,
                },
                OrphanItem {
                    class: OrphanClass::StaleLockOrRoot,
                    id: ".git/index.lock".to_owned(),
                    summary: "stale lock".to_owned(),
                    reachable_elsewhere: false,
                    reachability_locations: Vec::new(),
                    recovery: RecoveryGuidance::manual("delete '\\x1b[31m.git/index.lock'"),
                    blocks_gc: false,
                },
            ],
            unsaved_paths: Vec::new(),
            metadata_status: WorkingCopyMetadataStatus::Ok,
        };
        let plain = render(&dirty, false, 0, Style::plain());
        let colored = render(&dirty, false, 0, Style::colored());
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains("[blocks gc]"));
        assert!(plain.contains("wc\\x1b[2J"));
        assert!(plain.contains("command 'save\\x1b[31m--evil'"));
        assert!(!plain.contains("\\\\x1b"));
        assert!(plain.contains("refs/heads/\\x1b[1mmain"));
        assert!(plain.contains("next: run 'ord save -m 'ok\\x1b[0m''"));
        assert!(plain.contains("next: delete '\\x1b[31m.git/index.lock'"));
    }
}
