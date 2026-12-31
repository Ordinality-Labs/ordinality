//! Pack index inspection and guarded rebuild helpers for `ord verify` and
//! `ord verify --repair [--dry-run] [--yes]`.

use std::io;
use std::path::Path;

use pqvcs_cli_runtime::term::ProgressReporter;
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::{PackIndexIssue, PackIndexIssueKind};

use super::log::print as print_stdout;
use super::verify::{verify_repo_with_progress, VerifyArgs};
use super::verify_output::{render_styled, write_summary_fields};
use super::verify_repair::run_repair_confirmation;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json;
use crate::repo::Repo;

/// Formats a single [`PackIndexIssue`] with its escaped `.idx` / `.pack` path
/// and reason for human-readable diagnostics and repair plans.
pub(crate) fn format_pack_issue(issue: &PackIndexIssue) -> String {
    let idx_display = escape(issue.idx_path.as_os_str().as_encoded_bytes());
    let pack_display = escape(issue.pack_path.as_os_str().as_encoded_bytes());
    match &issue.kind {
        PackIndexIssueKind::CorruptIndex { reason } => {
            format!("{idx_display} ({reason}; paired pack {pack_display})")
        }
        PackIndexIssueKind::MissingIndex => {
            format!("{idx_display} (missing index for orphaned pack {pack_display})")
        }
    }
}

/// Strictly read-only pack index check for `ord verify`.
///
/// Surfaces the exact `.ord/objects/packs/` path and recovery hint for any
/// corrupt `.idx` file or orphaned `.pack` file missing its `.idx`.
pub(crate) fn check_pack_indexes(repo: &Repo) -> Result<(), CliError> {
    let issues = repo.store().inspect_pack_indexes()?;
    if let Some(first) = issues.into_iter().next() {
        let reason = match first.kind {
            PackIndexIssueKind::CorruptIndex { reason } => reason,
            PackIndexIssueKind::MissingIndex => {
                format!(
                    "missing pack index for orphaned pack {}",
                    first.pack_path.display()
                )
            }
        };
        return Err(KernelError::PackIndex {
            path: first.idx_path,
            reason,
        }
        .into());
    }
    Ok(())
}

/// Renders a strictly read-only dry-run preview of planned pack index rebuilds.
pub(crate) fn report_pack_index_dry_run(
    ctx: &RunContext,
    issues: &[PackIndexIssue],
) -> Result<(), CliError> {
    let items: Vec<String> = issues.iter().map(format_pack_issue).collect();
    if ctx.is_json() {
        return json::print_success_stream(ctx, "verify", |w| {
            w.object(|obj| {
                obj.field_str("status", "repairable_pack_indexes");
                obj.field_bool("dry_run", true);
                obj.field_bool("salvageable", true);
                obj.field_array("pack_index_issues", |arr| {
                    for issue in issues {
                        let kind = match issue.kind {
                            PackIndexIssueKind::CorruptIndex { .. } => "corrupt_index",
                            PackIndexIssueKind::MissingIndex => "missing_index",
                        };
                        let idx_path = escape(issue.idx_path.as_os_str().as_encoded_bytes());
                        let pack_path = escape(issue.pack_path.as_os_str().as_encoded_bytes());
                        arr.object(|o| {
                            o.field_str("kind", kind);
                            o.field_str("idx_path", &idx_path);
                            o.field_str("pack_path", &pack_path);
                        });
                    }
                });
            });
        });
    }

    let mut out = String::from("pack index issue(s) detected:\n");
    for item in &items {
        out.push_str(&format!("  - {item}\n"));
    }
    out.push_str(
        "dry-run: no changes made; run 'ord verify --repair --yes' to verify packfile(s), rebuild pack index(es), and re-verify the repository\n",
    );
    print_stdout(&out, ctx)
}

fn confirm_pack_index_repair(
    ctx: &RunContext,
    yes: bool,
    issues: &[PackIndexIssue],
) -> Result<bool, CliError> {
    let items: Vec<String> = issues.iter().map(format_pack_issue).collect();
    let prompt = format!(
        "Repair will validate packfile(s) and rebuild {} pack index(es):\n  - {}\nProceed? [y/N] ",
        issues.len(),
        items.join("\n  - "),
    );
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut output = ctx.stdout_writer();
    run_repair_confirmation(
        ctx,
        yes,
        ctx.stdin_is_interactive() && ctx.stdout_is_terminal(),
        &prompt,
        &mut input,
        &mut output,
    )
}

fn escaped_path(path: &Path) -> String {
    escape(path.as_os_str().as_encoded_bytes())
}

/// Rebuilds each damaged or missing `.idx` file under `LockMode::Write` after
/// full `.pack` verification, then re-verifies the repository.
pub(crate) fn apply_pack_index_repair(
    repo: &Repo,
    args: &VerifyArgs,
    ctx: &RunContext,
    issues: &[PackIndexIssue],
) -> Result<(), CliError> {
    if !confirm_pack_index_repair(ctx, args.yes, issues)? {
        return Ok(());
    }

    let mut progress = ProgressReporter::new(ctx);
    let mut rebuilt = Vec::with_capacity(issues.len());
    for issue in issues {
        let pack_display = escaped_path(&issue.pack_path);
        progress.phase(&format!("rebuilding pack index for {pack_display}..."));
        let summary = repo.store().rebuild_pack_index(&issue.pack_path)?;
        rebuilt.push(summary);
    }

    let verified = verify_repo_with_progress(repo, args.local_trust_only, &mut |step, count| {
        progress.set_phase(step, count.map(|n| (n, None)));
    })?;
    progress.finish();

    if ctx.is_json() {
        return json::print_success_stream(ctx, "verify", |w| {
            w.object(|obj| {
                obj.field_str("status", "repaired");
                obj.field_bool("repaired", true);
                obj.field_array("rebuilt_pack_indexes", |arr| {
                    for summary in &rebuilt {
                        let pack_path = escaped_path(&summary.pack_path);
                        let idx_path = escaped_path(&summary.idx_path);
                        arr.object(|o| {
                            o.field_str("pack_path", &pack_path);
                            o.field_str("idx_path", &idx_path);
                            o.field_u64("object_count", summary.object_count);
                        });
                    }
                });
                obj.field_object("summary", |s| write_summary_fields(s, &verified));
            });
        });
    }

    let mut out = String::new();
    for summary in &rebuilt {
        out.push_str(&format!(
            "rebuilt pack index {} from {} ({} objects)\n",
            escaped_path(&summary.idx_path),
            escaped_path(&summary.pack_path),
            summary.object_count,
        ));
    }
    out.push_str(&render_styled(&verified, ctx.presentation().style()));
    print_stdout(&out, ctx)
}
