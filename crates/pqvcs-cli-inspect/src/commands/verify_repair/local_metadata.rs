//! Local working-copy metadata repair helpers for `ord verify --repair`.

use std::collections::BTreeMap;
use std::fs;
use std::io;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::local_metadata::{LocalMetadataReport, WcStateIssue};
use super::super::log::print as print_stdout;
use super::super::verify::{verify_repo_with_progress, Summary, VerifyArgs};
use super::super::verify_output::{render_styled, summary_json};
use super::super::{open_index_read_only, RunContext};
use super::{backup_dot_ord, run_repair_confirmation, RepairBackupScope};
use crate::display::escape;
use crate::error::CliError;
use crate::git::sync as git_sync;
use crate::helpers::{load_view, remove_dir_tree_no_follow};
use crate::json::{self, Json};
use crate::repo::{flush_dir, Repo};
use crate::wc::checkout;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::state::{self as wc_state, WcState};
use crate::wc::tree::{EmptyDirs, TreeCache};
use pqvcs_cli_runtime::term::ProgressReporter;

pub(super) fn report_local_metadata_dry_run(
    ctx: &RunContext,
    summary: &Summary,
    issues: &LocalMetadataReport,
) -> Result<(), CliError> {
    let items = issues.describe_items();
    if ctx.is_json() {
        return print_stdout(
            &json::success(
                "verify",
                Json::Object(vec![
                    ("status", Json::text("repairable_local_metadata")),
                    ("dry_run", Json::Bool(true)),
                    ("salvageable", Json::Bool(true)),
                    (
                        "local_metadata_issues",
                        Json::Array(items.iter().map(Json::text).collect()),
                    ),
                    (
                        "rebuilds_wc_state",
                        Json::Bool(issues.rebuilds_wc_state_from_scratch()),
                    ),
                    ("summary", summary_json(summary)),
                ]),
            ),
            ctx,
        );
    }
    let mut out = String::from(
        "oplog and object store are valid, but local working-copy metadata is damaged:\n",
    );
    for item in &items {
        out.push_str(&format!("  - {item}\n"));
    }
    if issues.rebuilds_wc_state_from_scratch() {
        out.push_str(
            "warning: rebuilding .ord/wc-state from scratch cannot recover unmaterialized, pending, or conflict-written cache records if any existed; .ord will be backed up before any changes\n",
        );
    }
    if issues.head_corrupt.is_some() {
        out.push_str(
            "warning: rebuilding .ord/head drops unrecoverable local HEAD transition history entries; .ord will be backed up before any changes\n",
        );
    }
    if issues.bisect_state_corrupt.is_some() {
        out.push_str(
            "warning: removing corrupt .ord/bisect-state.json cannot restore the pre-bisect tree automatically; verify working-copy files with 'ord status' after repair; .ord will be backed up before any changes\n",
        );
    }
    if issues.rebase_state_corrupt.is_some() {
        out.push_str(
            "warning: removing corrupt .ord/rebase-state cannot restore the pre-rebase view automatically; verify working-copy files with 'ord status' after repair; .ord will be backed up before any changes\n",
        );
    }
    if issues.git_export_pending_corrupt().is_some() {
        out.push_str(
            "warning: removing corrupt .ord/git/export-pending cannot replay the interrupted Git export automatically; run 'ord git sync' after repair to reconcile Git refs; .ord will be backed up before any changes\n",
        );
    }
    if !issues.workspace_roots_corrupt.is_empty() {
        out.push_str(
            "warning: removing corrupt .ord/workspaces/<name>/root metadata leaves the workspace view entry and any on-disk working directory intact; .ord will be backed up before any changes\n",
        );
    }
    if !issues.shelves_corrupt.is_empty() {
        out.push_str(
            "warning: removing damaged or stray entries under .ord/shelves/ drops any unrecoverable legacy shelf manifests; .ord will be backed up before any changes\n",
        );
    }
    out.push_str(
        "dry-run: no changes made; run 'ord verify --repair --yes' to back up .ord and repair local working-copy metadata\n",
    );
    print_stdout(&out, ctx)
}

pub(super) fn local_metadata_repair_prompt(issues: &LocalMetadataReport) -> String {
    let items = issues.describe_items().join(", ");
    let mut warning = String::new();
    if issues.rebuilds_wc_state_from_scratch() {
        warning.push_str(
            "\nWarning: rebuilding .ord/wc-state from scratch cannot recover unmaterialized, pending, or conflict-written cache records if any existed.",
        );
    }
    if issues.head_corrupt.is_some() {
        warning.push_str(
            "\nWarning: rebuilding .ord/head drops unrecoverable local HEAD transition history entries.",
        );
    }
    if issues.bisect_state_corrupt.is_some() {
        warning.push_str(
            "\nWarning: removing corrupt .ord/bisect-state.json cannot restore the pre-bisect tree automatically; verify working-copy files with 'ord status' afterward.",
        );
    }
    if issues.rebase_state_corrupt.is_some() {
        warning.push_str(
            "\nWarning: removing corrupt .ord/rebase-state cannot restore the pre-rebase view automatically; verify working-copy files with 'ord status' afterward.",
        );
    }
    if issues.git_export_pending_corrupt().is_some() {
        warning.push_str(
            "\nWarning: removing corrupt .ord/git/export-pending cannot replay the interrupted Git export automatically; run 'ord git sync' afterward to reconcile Git refs.",
        );
    }
    if !issues.workspace_roots_corrupt.is_empty() {
        warning.push_str(
            "\nWarning: removing corrupt .ord/workspaces/<name>/root metadata leaves the workspace view entry and any on-disk working directory intact.",
        );
    }
    if !issues.shelves_corrupt.is_empty() {
        warning.push_str(
            "\nWarning: removing damaged or stray entries under .ord/shelves/ drops any unrecoverable legacy shelf manifests.",
        );
    }
    format!(
        "Repair will back up .ord and rebuild damaged local working-copy metadata ({items}).{warning}\nProceed? [y/N] "
    )
}

fn confirm_local_metadata_repair(
    ctx: &RunContext,
    yes: bool,
    issues: &LocalMetadataReport,
) -> Result<bool, CliError> {
    let prompt = local_metadata_repair_prompt(issues);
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

pub(super) fn apply_local_metadata_repair(
    repo: &Repo,
    args: &VerifyArgs,
    ctx: &RunContext,
    issues: &LocalMetadataReport,
) -> Result<(), CliError> {
    if !confirm_local_metadata_repair(ctx, args.yes, issues)? {
        return Ok(());
    }
    let mut progress = ProgressReporter::new(ctx);
    progress.phase("backing up .ord...");
    let backup_scope = if !issues.workspace_roots_corrupt.is_empty()
        || !issues.shelves_corrupt.is_empty()
        || issues.bridge_config_repairable().is_some()
    {
        RepairBackupScope::SharedAndWorkspace
    } else {
        RepairBackupScope::WorkspaceLocal
    };
    let backup_dir = backup_dot_ord(repo, backup_scope)?;
    let backup_display = escape(backup_dir.as_os_str().as_encoded_bytes());
    let mut repaired_items = Vec::new();

    let idx = open_index_read_only(repo)?;
    let current_view = match idx.current_view() {
        Some(view_id) => Some(load_view(repo.store(), view_id)?),
        None => None,
    };

    if issues.wc_rev_corrupt.is_some()
        && let Some(ref view) = current_view
    {
        let ws_rev = repo.workspace_working_copy(view)?;
        repo.write_wc_rev(ws_rev)?;
        repaired_items.push("rebuilt .ord/wc-rev from current view".to_owned());
    }

    if issues.checkout_pending.corrupt().is_some() {
        let marker = checkout::marker_path(repo);
        match fs::remove_file(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CliError::Io {
                    path: marker,
                    source,
                });
            }
        }
        flush_dir(repo.workspace_dir())?;
        repaired_items.push("removed corrupt .ord/checkout-pending".to_owned());
    }

    if issues.head_corrupt.is_some() {
        if !ctx.is_json() {
            ctx.write_warning(&format!(
                "rebuilding .ord/head from the current view (backup saved at {backup_display}); unrecoverable local HEAD transition history entries were dropped"
            ));
        }
        let desired = if let Some(ref view) = current_view {
            let ws_rev = repo.workspace_working_copy(view)?;
            let wc_change =
                Change::decode(&repo.store().get(ws_rev)?).map_err(KernelError::from)?;
            pqvcs_cli_core::head::reconcile_for_view(view, wc_change.parents.first(), None, false)
                .unwrap_or(pqvcs_cli_core::head::LocalHead::Detached)
        } else {
            pqvcs_cli_core::head::LocalHead::Detached
        };
        pqvcs_cli_core::head::replace(repo, &desired)?;
        repaired_items.push("rebuilt .ord/head atomically from current view".to_owned());
    }

    if issues.bisect_state_corrupt.is_some() {
        if !ctx.is_json() {
            ctx.write_warning(&format!(
                "removed corrupt .ord/bisect-state.json (backup saved at {backup_display}); the pre-bisect tree cannot be restored automatically — verify your working-copy files with 'ord status'"
            ));
        }
        super::super::bisect::state::BisectState::remove_force(repo)?;
        repaired_items.push("removed corrupt .ord/bisect-state.json".to_owned());
    }

    if issues.rebase_state_corrupt.is_some() {
        if !ctx.is_json() {
            ctx.write_warning(&format!(
                "removed corrupt .ord/rebase-state (backup saved at {backup_display}); the pre-rebase view cannot be restored automatically — verify your working-copy files with 'ord status'"
            ));
        }
        pqvcs_cli_engine::commands::rebase_state::remove_state_force(repo)?;
        repaired_items.push("removed corrupt .ord/rebase-state".to_owned());
    }

    if issues.git_export_pending_corrupt().is_some() {
        if !ctx.is_json() {
            ctx.write_warning(&format!(
                "removed corrupt .ord/git/export-pending (backup saved at {backup_display}); run 'ord git sync' to reconcile Git refs"
            ));
        }
        let marker = git_sync::marker_path(repo);
        match fs::symlink_metadata(&marker) {
            Ok(meta) if meta.is_dir() => {
                remove_dir_tree_no_follow(&marker)?;
            }
            Ok(_) => fs::remove_file(&marker).map_err(|source| CliError::Io {
                path: marker.clone(),
                source,
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CliError::Io {
                    path: marker,
                    source,
                });
            }
        }
        if let Some(parent) = marker.parent() {
            flush_dir(parent)?;
        }
        repaired_items.push("removed corrupt .ord/git/export-pending".to_owned());
    }

    if let Some(bridge) = issues.bridge_config_repairable() {
        crate::git::colocate::write_config(&repo.dir().join("git"), &bridge.expected)?;
        repaired_items.push(format!(
            "reconstructed .ord/git/config (object_format = {})",
            super::super::bridge_config::format_name(bridge.expected.object_format),
        ));
    }

    for entry in &issues.workspace_roots_corrupt {
        let escaped_name = escape(entry.name.as_bytes());
        if !ctx.is_json() {
            ctx.write_warning(&format!(
                "removed corrupt .ord/workspaces/{escaped_name}/root (backup saved at {backup_display}); the workspace view entry and any on-disk working directory were not deleted"
            ));
        }
        let root_path = &entry.failure.path;
        match fs::symlink_metadata(root_path) {
            Ok(meta) if meta.is_dir() => {
                fs::remove_dir_all(root_path).map_err(|source| CliError::Io {
                    path: root_path.clone(),
                    source,
                })?
            }
            Ok(_) => fs::remove_file(root_path).map_err(|source| CliError::Io {
                path: root_path.clone(),
                source,
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CliError::Io {
                    path: root_path.clone(),
                    source,
                });
            }
        }
        if let Some(parent) = root_path.parent() {
            match fs::remove_dir(parent) {
                Ok(()) => {
                    let ws_parent = repo.dir().join("workspaces");
                    if ws_parent.is_dir() {
                        flush_dir(&ws_parent)?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => {
                    if parent.is_dir() {
                        flush_dir(parent)?;
                    }
                }
            }
        }
        repaired_items.push(format!(
            "removed corrupt .ord/workspaces/{escaped_name}/root"
        ));
    }

    if !issues.shelves_corrupt.is_empty() {
        for entry in &issues.shelves_corrupt {
            let label = if entry.is_shelves_dir {
                ".ord/shelves".to_owned()
            } else {
                format!(".ord/shelves/{}", escape(entry.file_name.as_bytes()))
            };
            if !ctx.is_json() {
                ctx.write_warning(&format!(
                    "removed damaged shelf entry {label} (backup saved at {backup_display}); any unrecoverable legacy shelf manifest was dropped"
                ));
            }
            let target = &entry.failure.path;
            match fs::symlink_metadata(target) {
                Ok(meta) if meta.is_dir() => {
                    remove_dir_tree_no_follow(target)?;
                }
                Ok(_) => fs::remove_file(target).map_err(|source| CliError::Io {
                    path: target.clone(),
                    source,
                })?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(CliError::Io {
                        path: target.clone(),
                        source,
                    });
                }
            }
            repaired_items.push(format!("removed damaged shelf entry {label}"));
        }
        let shelves_dir = super::super::shelve_store::shelves_dir(repo);
        if shelves_dir.is_dir() {
            flush_dir(&shelves_dir)?;
        } else {
            flush_dir(repo.dir())?;
        }
    }

    match &issues.wc_state_issue {
        Some(WcStateIssue::TruncatedJournalTail) => {
            if let Some(state) = WcState::load_optional(repo)? {
                state.save(repo)?;
                repaired_items.push(
                    "compacted .ord/wc-state and removed damaged .ord/wc-state.journal".to_owned(),
                );
            }
        }
        Some(WcStateIssue::Corrupt(_)) => {
            progress.clear();
            if !ctx.is_json() {
                ctx.write_warning(&format!(
                    "rebuilding .ord/wc-state from scratch (backup saved at {backup_display}); any unmaterialized, pending, or conflict-written cache records cannot be recovered from the damaged cache"
                ));
            }
            progress.phase("rebuilding working-copy state...");
            rebuild_wc_state_from_view_and_disk(repo, &idx, current_view.as_ref())?;
            repaired_items.push(
                "rebuilt .ord/wc-state atomically from current view and working copy".to_owned(),
            );
        }
        None => {}
    }

    let verified = verify_repo_with_progress(repo, args.local_trust_only, &mut |step, count| {
        progress.set_phase(step, count.map(|n| (n, None)));
    })?;
    progress.finish();
    if ctx.is_json() {
        return print_stdout(
            &json::success(
                "verify",
                Json::Object(vec![
                    ("status", Json::text("repaired")),
                    ("repaired", Json::Bool(true)),
                    (
                        "repaired_items",
                        Json::Array(repaired_items.iter().map(Json::text).collect()),
                    ),
                    ("backup_path", Json::text(&backup_display)),
                    ("summary", summary_json(&verified)),
                ]),
            ),
            ctx,
        );
    }

    let mut out = format!(
        "backed up .ord to {backup_display}\n\
         note: backup is stored inside .ord/backups/; move it outside .ord/ before deleting .ord/ manually\n"
    );
    for item in &repaired_items {
        out.push_str(&format!("repaired: {item}\n"));
    }
    out.push_str(&render_styled(&verified, ctx.presentation().style()));
    print_stdout(&out, ctx)
}

fn rebuild_wc_state_from_view_and_disk(
    repo: &Repo,
    idx: &crate::ops::OpIndex,
    current_view: Option<&pqvcs_kernel::history::View>,
) -> Result<(), CliError> {
    let state_path = wc_state::path(repo);
    let journal_path = repo.workspace_dir().join("wc-state.journal");
    for p in [&state_path, &journal_path] {
        match fs::remove_file(p) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(CliError::Io {
                    path: p.to_path_buf(),
                    source,
                });
            }
        }
    }
    let Some(view) = current_view else {
        WcState::new(SystemClock.now()).save(repo)?;
        return Ok(());
    };
    let ws_rev = repo.workspace_working_copy(view)?;
    let old_rev = Change::decode(&repo.store().get(ws_rev)?).map_err(KernelError::from)?;
    let mut tree_cache = TreeCache::new(repo.store());
    let mut old_entries = BTreeMap::new();
    tree_cache.flatten(&old_rev.tree, &mut old_entries, None, EmptyDirs::Keep)?;

    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = scan_revision_with_store(repo, idx, &[], &overlay)?;
    let mut kept_records = scan.state.records;
    kept_records.retain(|path, rec| old_entries.get(path) == rec.state.entry().as_ref());
    WcState::from_parts(scan.state.written_ms, kept_records).save(repo)
}
