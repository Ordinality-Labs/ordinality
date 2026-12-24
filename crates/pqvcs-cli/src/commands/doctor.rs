//! `ord doctor [--json]`: read-only diagnostic scanner for stranded local work
//! across all seven M9b R13 orphan classes (SCRUM-333).
//!
//! Strictly read-only: opens the repository via
//! [`Repo::open_read_only_nonblocking`], opens the operation index read-only,
//! scans unsaved working-copy edits through an ephemeral `ScanOverlayStore`,
//! and never mutates `.ord` or blocks behind an active writer.

use std::fmt::Write as _;

use clap::Args;

use super::orphan::{self, OrphanClass, OrphanReport};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::repo::Repo;

/// Payload schema identifier inside the `ordinality.cli.v1` envelope.
pub(crate) const DOCTOR_PAYLOAD_SCHEMA: &str = "ordinality.doctor.v1";

/// Arguments of `ord doctor`.
#[derive(Debug, Default, Args)]
pub(crate) struct DoctorArgs {
    /// Write the stable JSON envelope (`ordinality.cli.v1`) instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

/// Runs `ord doctor` in strictly read-only, non-blocking mode.
pub(crate) fn doctor(args: &DoctorArgs, ctx: &RunContext) -> Result<(), CliError> {
    let (repo, lock_status) = Repo::open_read_only_nonblocking(ctx.repo_dir())?;
    let idx = super::open_index_read_only(&repo)?;
    let report = orphan::scan_repo(&repo, &idx, lock_status)?;
    if args.json {
        crate::term::print_direct(&json::success("doctor", report_json(&report)))?;
    } else {
        crate::term::print_human(&render(&report), ctx.presentation())?;
    }
    Ok(())
}

/// Renders the human-readable `ord doctor` report following R11 guidance
/// (what happened, what was kept, what to do next).
pub(crate) fn render(report: &OrphanReport) -> String {
    let mut out = String::new();
    let root_display = escape(report.root.as_os_str().as_encoded_bytes());
    if report.is_clean() {
        let _ = writeln!(out, "doctor: healthy (0 orphan items) in {root_display}");
        let _ = writeln!(
            out,
            "kept: repository inspected read-only; no files or metadata were modified"
        );
        return out;
    }

    let total = report.items.len();
    let blocking = report.blocking_items().len();
    let _ = writeln!(
        out,
        "doctor: found {total} orphan item(s) ({blocking} blocking gc) in {root_display}"
    );
    let _ = writeln!(
        out,
        "kept: repository inspected read-only; no files or metadata were modified"
    );

    for item in &report.items {
        let reachability = if item.reachable_elsewhere {
            format!(
                "reachable elsewhere ({})",
                item.reachability_locations.join(", ")
            )
        } else {
            "local-only (not reachable elsewhere)".to_owned()
        };
        let gc_note = if item.blocks_gc { " [blocks gc]" } else { "" };
        let _ = writeln!(
            out,
            "  - [{}] {}: {} ({reachability}){gc_note}",
            item.class.label(),
            item.id,
            item.summary,
        );
        let _ = writeln!(out, "    next: run '{}'", item.recovery_command);
    }
    out
}

/// Serializes an [`OrphanReport`] into the `ordinality.cli.v1` JSON payload.
pub(crate) fn report_json(report: &OrphanReport) -> Json {
    let root_display = escape(report.root.as_os_str().as_encoded_bytes());
    let counts = Json::Object(vec![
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
    ]);
    Json::Object(vec![
        ("schema", Json::text(DOCTOR_PAYLOAD_SCHEMA)),
        ("healthy", Json::Bool(report.is_clean())),
        ("blocking_gc", Json::Bool(report.has_blocking_items())),
        ("root", Json::text(&root_display)),
        ("colocated", Json::Bool(report.colocated)),
        ("counts", counts),
        (
            "orphans",
            Json::Array(report.items.iter().map(|i| i.to_json()).collect()),
        ),
    ])
}
