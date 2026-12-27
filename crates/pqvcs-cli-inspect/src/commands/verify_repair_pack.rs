//! Pack index inspection and guarded rebuild helpers for `ord verify` and
//! `ord verify --repair [--dry-run] [--yes]`.

use std::io::{self, IsTerminal};
use std::path::Path;

use pqvcs_cli_runtime::term::ProgressReporter;
use pqvcs_kernel::store::{PackIndexIssue, PackIndexIssueKind};
use pqvcs_kernel::KernelError;

use super::log::print as print_stdout;
use super::verify::{verify_repo_with_progress, VerifyArgs};
use super::verify_output::{render_styled, summary_json};
use super::verify_repair::run_repair_confirmation;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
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
        let issue_json: Vec<Json> = issues
            .iter()
            .map(|issue| {
                let kind = match issue.kind {
                    PackIndexIssueKind::CorruptIndex { .. } => "corrupt_index",
                    PackIndexIssueKind::MissingIndex => "missing_index",
                };
                Json::Object(vec![
                    ("kind", Json::text(kind)),
                    (
                        "idx_path",
                        Json::text(escape(issue.idx_path.as_os_str().as_encoded_bytes())),
                    ),
                    (
                        "pack_path",
                        Json::text(escape(issue.pack_path.as_os_str().as_encoded_bytes())),
                    ),
                ])
            })
            .collect();
        return print_stdout(
            &json::success(
                "verify",
                Json::Object(vec![
                    ("status", Json::text("repairable_pack_indexes")),
                    ("dry_run", Json::Bool(true)),
                    ("salvageable", Json::Bool(true)),
                    ("pack_index_issues", Json::Array(issue_json)),
                ]),
            ),
            ctx,
        );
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
        stdin.is_terminal() && ctx.stdout_is_terminal(),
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
        let rebuilt_json: Vec<Json> = rebuilt
            .iter()
            .map(|summary| {
                Json::Object(vec![
                    ("pack_path", Json::text(escaped_path(&summary.pack_path))),
                    ("idx_path", Json::text(escaped_path(&summary.idx_path))),
                    ("object_count", Json::Number(summary.object_count)),
                ])
            })
            .collect();
        return print_stdout(
            &json::success(
                "verify",
                Json::Object(vec![
                    ("status", Json::text("repaired")),
                    ("repaired", Json::Bool(true)),
                    ("rebuilt_pack_indexes", Json::Array(rebuilt_json)),
                    ("summary", summary_json(&verified)),
                ]),
            ),
            ctx,
        );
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
