//! `ord verify --repair [--dry-run] [--yes]`: guided oplog prefix salvage.
//!
//! When `.ord/oplog` has mid-file frame corruption and the prefix before the
//! corrupt frame passes every cryptographic, chain, object, and bridge check,
//! `--repair` can salvage that prefix:
//!
//! 1. `--dry-run` opens under [`LockMode::Read`], reports the failing frame,
//!    salvageable operation count, byte boundary, and last valid `Op_ID`, and
//!    never mutates `.ord/` or the working copy.
//! 2. Without `--dry-run`, `--repair` requires confirmation (`--yes` off a
//!    terminal, or interactive `y`/`yes` on a terminal), creates a timestamped
//!    backup inside `.ord/backups/`, truncates `.ord/oplog` to the verified prefix,
//!    re-syncs the working copy to the last valid view, and re-runs
//!    [`verify_repo`] to confirm the repaired repository passes.
//! 3. When a reachable object is missing or corrupt, or any operation before
//!    the corruption boundary fails verification, `--repair` refuses
//!    destructive changes and explains what is damaged.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::local_metadata::{inspect_local_metadata, LocalMetadataReport, WcStateIssue};
use super::log::print as print_stdout;
use super::undo::working_copy_tree;
use super::verify::{diagnose_repo_with_len, verify_repo_with_progress, Summary, VerifyArgs};
use super::verify_output::{render_styled, summary_json};
use super::{open_index_read_only, open_index_write, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::git::sync as git_sync;
use crate::helpers::{load_view, remove_dir_tree_no_follow};
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::repo::{flush_dir, LockMode, Repo};
use crate::wc::checkout;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::state::{self as wc_state, Entry, WcState};
use crate::wc::tree::{build_tree, EmptyDirs, TreeCache};
use pqvcs_cli_runtime::term::ProgressReporter;

const MAX_BACKUP_ATTEMPTS: u32 = 1000;

/// Diagnosis returned by [`diagnose_repo`] for `ord verify --repair`.
pub(crate) enum RepairDiagnosis {
    /// The repository passed all verification checks.
    Healthy(Summary),
    /// Mid-file oplog corruption with a completely valid prefix `0..corrupt_position`.
    SalvageableOplog {
        corrupt_position: u64,
        valid_ops: u64,
        valid_prefix_bytes: u64,
        oplog_len: u64,
        last_valid_op: ObjectId,
        last_valid_view: ObjectId,
    },
    /// Corruption or missing objects prevent safe prefix truncation.
    Unrepairable { position: u64, reason: String },
}

pub(crate) fn classify_failure(
    position: usize,
    reason: String,
    corruption_info: Option<(u64, u64)>,
    oplog_len: u64,
    valid_ops: u64,
    last_op: Option<(ObjectId, ObjectId)>,
) -> RepairDiagnosis {
    if let Some((corrupt_pos, valid_prefix_bytes)) = corruption_info {
        let corrupt_usize = usize::try_from(corrupt_pos).unwrap_or(usize::MAX);
        if position == corrupt_usize
            && valid_ops > 0
            && let Some((last_valid_op, last_valid_view)) = last_op
        {
            return RepairDiagnosis::SalvageableOplog {
                corrupt_position: corrupt_pos,
                valid_ops,
                valid_prefix_bytes,
                oplog_len,
                last_valid_op,
                last_valid_view,
            };
        }
    }
    RepairDiagnosis::Unrepairable {
        position: u64::try_from(position).unwrap_or(u64::MAX),
        reason,
    }
}

fn diagnose_repo(repo: &Repo, local_trust_only: bool) -> Result<RepairDiagnosis, CliError> {
    repo.verify_oplog_owner()?;
    let oplog_path = repo.dir().join("oplog");
    let oplog_len = match fs::symlink_metadata(&oplog_path) {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => {
            return Ok(RepairDiagnosis::Unrepairable {
                position: 0,
                reason: "the operation log is not a file".to_owned(),
            });
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(RepairDiagnosis::Unrepairable {
                position: 0,
                reason: "the operation log is missing".to_owned(),
            });
        }
        Err(e) => {
            return Err(CliError::Io {
                path: oplog_path,
                source: e,
            });
        }
    };
    diagnose_repo_with_len(repo, oplog_len, local_trust_only)
}

/// Entry point for `ord verify --repair [--dry-run] [--yes]`.
pub(crate) fn repair(args: &VerifyArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return repair_dry_run(args, ctx);
    }
    let repo = ctx.open_repo(LockMode::Write)?;
    let pack_issues = repo.store().inspect_pack_indexes()?;
    if !pack_issues.is_empty() {
        return super::verify_repair_pack::apply_pack_index_repair(&repo, args, ctx, &pack_issues);
    }
    let mut progress = ProgressReporter::new(ctx);
    progress.phase("diagnosing repository...");
    let diagnosis = diagnose_repo(&repo, args.local_trust_only)?;
    match diagnosis {
        RepairDiagnosis::Healthy(summary) => {
            let issues = inspect_local_metadata(&repo);
            progress.finish();
            if let Some(unrep) = issues.bridge_config_unrepairable() {
                return Err(CliError::VerifyUnrepairable {
                    position: 0,
                    reason: format!(
                        "cannot safely repair: {} (.ord was not modified)",
                        unrep.refusal_reason
                    ),
                });
            }
            if issues.has_repairable_issues() {
                return apply_local_metadata_repair(&repo, args, ctx, &issues);
            }
            if ctx.is_json() {
                return print_stdout(
                    &json::success(
                        "verify",
                        Json::Object(vec![
                            ("status", Json::text("healthy")),
                            ("repaired", Json::Bool(false)),
                            ("summary", summary_json(&summary)),
                        ]),
                    ),
                    ctx,
                );
            }
            print_stdout("repository is already valid; nothing to repair\n", ctx)?;
            print_stdout(&render_styled(&summary, ctx.presentation().style()), ctx)
        }
        RepairDiagnosis::Unrepairable { position, reason } => {
            progress.finish();
            Err(CliError::VerifyUnrepairable {
                position,
                reason: format!("cannot safely repair: {reason} (.ord was not modified)"),
            })
        }
        RepairDiagnosis::SalvageableOplog {
            corrupt_position,
            valid_ops,
            valid_prefix_bytes,
            oplog_len,
            last_valid_op,
            last_valid_view,
        } => {
            progress.clear();
            let confirmed = confirm_repair(
                ctx,
                args.yes,
                corrupt_position,
                valid_ops,
                valid_prefix_bytes,
                oplog_len,
                &last_valid_op,
            )?;
            if !confirmed {
                progress.finish();
                return Ok(());
            }

            progress.phase("backing up .ord...");
            let backup_dir = backup_dot_ord(&repo, RepairBackupScope::SharedAndWorkspace)?;
            progress.phase("truncating operation log...");
            truncate_oplog(&repo, valid_prefix_bytes)?;
            progress.phase("syncing working copy...");
            sync_working_copy_to_view(&repo, &last_valid_view, ctx)?;

            let verified =
                verify_repo_with_progress(&repo, args.local_trust_only, &mut |step, count| {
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
                            ("corrupt_position", Json::Number(corrupt_position)),
                            ("salvaged_operations", Json::Number(valid_ops)),
                            ("valid_prefix_bytes", Json::Number(valid_prefix_bytes)),
                            ("original_oplog_bytes", Json::Number(oplog_len)),
                            ("last_valid_op", Json::text(last_valid_op.render())),
                            (
                                "backup_path",
                                Json::text(escape(backup_dir.as_os_str().as_encoded_bytes())),
                            ),
                            ("summary", summary_json(&verified)),
                        ]),
                    ),
                    ctx,
                );
            }

            let mut out = format!(
                "backed up .ord to {}\n\
                 note: backup is stored inside .ord/backups/; move it outside .ord/ before deleting .ord/ manually\n\
                 truncated .ord/oplog from {} to {} bytes (salvaged {} valid operations before corrupt frame {})\n\
                 last valid operation: {}\n",
                escape(backup_dir.as_os_str().as_encoded_bytes()),
                oplog_len,
                valid_prefix_bytes,
                valid_ops,
                corrupt_position,
                last_valid_op.render(),
            );
            out.push_str(&render_styled(&verified, ctx.presentation().style()));
            print_stdout(&out, ctx)
        }
    }
}

fn repair_dry_run(args: &VerifyArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let pack_issues = repo.store().inspect_pack_indexes()?;
    if !pack_issues.is_empty() {
        return super::verify_repair_pack::report_pack_index_dry_run(ctx, &pack_issues);
    }
    let mut progress = ProgressReporter::new(ctx);
    progress.phase("diagnosing repository...");
    let diagnosis = diagnose_repo(&repo, args.local_trust_only)?;
    progress.finish();
    match diagnosis {
        RepairDiagnosis::Healthy(summary) => {
            let issues = inspect_local_metadata(&repo);
            if let Some(unrep) = issues.bridge_config_unrepairable() {
                return Err(CliError::VerifyUnrepairable {
                    position: 0,
                    reason: format!(
                        "cannot safely repair: {} (.ord was not modified)",
                        unrep.refusal_reason
                    ),
                });
            }
            if issues.has_repairable_issues() {
                return report_local_metadata_dry_run(ctx, &summary, &issues);
            }
            if ctx.is_json() {
                return print_stdout(
                    &json::success(
                        "verify",
                        Json::Object(vec![
                            ("status", Json::text("healthy")),
                            ("dry_run", Json::Bool(true)),
                            ("salvageable", Json::Bool(false)),
                            ("summary", summary_json(&summary)),
                        ]),
                    ),
                    ctx,
                );
            }
            print_stdout("repository is already valid; nothing to repair\n", ctx)?;
            print_stdout(&render_styled(&summary, ctx.presentation().style()), ctx)
        }
        RepairDiagnosis::Unrepairable { position, reason } => Err(CliError::VerifyUnrepairable {
            position,
            reason: format!("cannot safely repair: {reason} (.ord was not modified)"),
        }),
        RepairDiagnosis::SalvageableOplog {
            corrupt_position,
            valid_ops,
            valid_prefix_bytes,
            oplog_len,
            last_valid_op,
            ..
        } => {
            if ctx.is_json() {
                return print_stdout(
                    &json::success(
                        "verify",
                        Json::Object(vec![
                            ("status", Json::text("salvageable")),
                            ("dry_run", Json::Bool(true)),
                            ("salvageable", Json::Bool(true)),
                            ("corrupt_position", Json::Number(corrupt_position)),
                            ("salvaged_operations", Json::Number(valid_ops)),
                            ("valid_prefix_bytes", Json::Number(valid_prefix_bytes)),
                            ("original_oplog_bytes", Json::Number(oplog_len)),
                            ("last_valid_op", Json::text(last_valid_op.render())),
                        ]),
                    ),
                    ctx,
                );
            }
            let out = format!(
                "oplog corruption detected at operation {corrupt_position}\n\
                 salvageable prefix: {valid_ops} valid operations ({valid_prefix_bytes} of {oplog_len} bytes)\n\
                 last valid operation: {}\n\
                 dry-run: no changes made; run 'ord verify --repair --yes' to back up .ord, truncate .ord/oplog to {valid_prefix_bytes} bytes, re-sync the working copy, and re-verify\n",
                last_valid_op.render(),
            );
            print_stdout(&out, ctx)
        }
    }
}

pub(super) fn run_repair_confirmation(
    ctx: &RunContext,
    yes: bool,
    is_terminal: bool,
    prompt: &str,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<bool, CliError> {
    let accepted = ctx.confirm_prompt_in(yes, is_terminal, prompt, input, output)?;
    if !accepted {
        output
            .write_all(b"repair cancelled; .ord was not modified\n")
            .and_then(|()| output.flush())
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard output>"),
                source,
            })?;
    }
    Ok(accepted)
}

fn confirm_repair(
    ctx: &RunContext,
    yes: bool,
    corrupt_position: u64,
    valid_ops: u64,
    valid_prefix_bytes: u64,
    oplog_len: u64,
    last_valid_op: &ObjectId,
) -> Result<bool, CliError> {
    let prompt = format!(
        "Repair will back up .ord, truncate .ord/oplog from {oplog_len} to {valid_prefix_bytes} bytes \
         (keeping {valid_ops} operations up to {}, discarding corrupt frame {corrupt_position} and later), \
         and re-sync the working copy.\nProceed? [y/N] ",
        last_valid_op.render(),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepairBackupScope {
    /// Repairs only workspace-local metadata under `repo.workspace_dir()`.
    WorkspaceLocal,
    /// Repairs shared repository state under `repo.dir()` (and may also update
    /// workspace-local state under `repo.workspace_dir()`).
    SharedAndWorkspace,
}

/// Copies `.ord` state to a timestamped backup directory
/// `<target_ord_dir>/backups/repair-<unix-ms>`, where `<target_ord_dir>` is
/// `repo.workspace_dir()` (equal to `repo.dir()` for the primary workspace).
///
/// When a secondary (linked) workspace repairs shared state, both `repo.dir()`
/// and `repo.workspace_dir()` are backed up into `primary/` and `workspace/`
/// subdirectories respectively.
fn backup_dot_ord(repo: &Repo, scope: RepairBackupScope) -> Result<PathBuf, CliError> {
    let target_ord_dir = repo.workspace_dir();
    let backups_root = target_ord_dir.join("backups");
    match fs::create_dir(&backups_root) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(CliError::Io {
                path: backups_root,
                source,
            });
        }
    }

    let mut unix_ms = SystemClock.now();
    let mut attempts: u32 = 0;
    let backup_dir = loop {
        let candidate = backups_root.join(format!("repair-{unix_ms}"));
        match fs::create_dir(&candidate) {
            Ok(()) => break candidate,
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_BACKUP_ATTEMPTS =>
            {
                unix_ms = unix_ms.saturating_add(1);
                attempts = attempts.saturating_add(1);
            }
            Err(source) => {
                return Err(CliError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    };

    if scope == RepairBackupScope::SharedAndWorkspace && repo.is_secondary_workspace() {
        let primary_dst = backup_dir.join("primary");
        fs::create_dir(&primary_dst).map_err(|source| CliError::Io {
            path: primary_dst.clone(),
            source,
        })?;
        copy_dir_recursive(repo.dir(), &primary_dst, true)?;
        flush_dir(&primary_dst)?;

        let workspace_dst = backup_dir.join("workspace");
        fs::create_dir(&workspace_dst).map_err(|source| CliError::Io {
            path: workspace_dst.clone(),
            source,
        })?;
        copy_dir_recursive(repo.workspace_dir(), &workspace_dst, true)?;
        flush_dir(&workspace_dst)?;
    } else {
        copy_dir_recursive(target_ord_dir, &backup_dir, true)?;
    }

    flush_dir(&backup_dir)?;
    flush_dir(&backups_root)?;
    flush_dir(target_ord_dir)?;
    Ok(backup_dir)
}

fn copy_dir_recursive(src: &Path, dst: &Path, is_root: bool) -> Result<(), CliError> {
    let entries = fs::read_dir(src).map_err(|source| CliError::Io {
        path: src.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: src.to_path_buf(),
            source,
        })?;
        let name = entry.file_name();
        // Skip the active lock file so Windows sharing locks cannot block backup,
        // and skip the backups directory so repeated repairs do not nest prior backups.
        if is_root && (name == "lock" || name == "backups") {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let meta = fs::symlink_metadata(&src_path).map_err(|source| CliError::Io {
            path: src_path.clone(),
            source,
        })?;
        if meta.is_dir() {
            fs::create_dir(&dst_path).map_err(|source| CliError::Io {
                path: dst_path.clone(),
                source,
            })?;
            copy_dir_recursive(&src_path, &dst_path, false)?;
            flush_dir(&dst_path)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|source| CliError::Io {
                path: dst_path.clone(),
                source,
            })?;
            let f = OpenOptions::new()
                .read(true)
                .open(&dst_path)
                .map_err(|source| CliError::Io {
                    path: dst_path.clone(),
                    source,
                })?;
            let _ = f.sync_data();
        }
    }
    Ok(())
}

fn truncate_oplog(repo: &Repo, valid_prefix_bytes: u64) -> Result<(), CliError> {
    let oplog_path = repo.dir().join("oplog");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&oplog_path)
        .map_err(|source| CliError::Io {
            path: oplog_path.clone(),
            source,
        })?;
    file.set_len(valid_prefix_bytes)
        .map_err(|source| CliError::Io {
            path: oplog_path.clone(),
            source,
        })?;
    file.sync_data().map_err(|source| CliError::Io {
        path: oplog_path,
        source,
    })?;
    flush_dir(repo.dir())?;
    Ok(())
}

fn sync_working_copy_to_view(
    repo: &Repo,
    target_view_id: &ObjectId,
    ctx: &RunContext,
) -> Result<(), CliError> {
    let target_view = load_view(repo.store(), target_view_id)?;
    let target_tree = working_copy_tree(repo, repo.store(), &target_view)?;

    // Clear any stale checkout marker from discarded operations before syncing.
    let marker = checkout::marker_path(repo);
    if marker.exists() {
        let _ = fs::remove_file(&marker);
    }

    // Reconstruct the pre-repair working-copy tree from `.ord/wc-state` so
    // files materialized by discarded operations are cleanly removed/reverted.
    let from_tree = match WcState::load(repo) {
        Ok(state) if !state.records.is_empty() => {
            let flat: BTreeMap<Vec<u8>, Entry> = state
                .records
                .iter()
                .filter_map(|(path, rec)| rec.state.entry().map(|entry| (path.to_vec(), entry)))
                .collect();
            repo.with_store_batch(|batch| build_tree(batch, &flat))?
        }
        _ => repo.store().put(&Tree::empty().encode()?)?,
    };

    let mut idx = open_index_write(repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());

    checkout::begin(repo, &from_tree, &target_tree)?;
    let _ = checkout::checkout(repo, &mut idx, &signer, &from_tree, &target_tree)?;
    Ok(())
}

fn report_local_metadata_dry_run(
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

fn confirm_local_metadata_repair(
    ctx: &RunContext,
    yes: bool,
    issues: &LocalMetadataReport,
) -> Result<bool, CliError> {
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
    let prompt = format!(
        "Repair will back up .ord and rebuild damaged local working-copy metadata ({items}).{warning}\nProceed? [y/N] "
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

fn apply_local_metadata_repair(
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
        super::bisect::state::BisectState::remove_force(repo)?;
        repaired_items.push("removed corrupt .ord/bisect-state.json".to_owned());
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
            super::bridge_config::format_name(bridge.expected.object_format),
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
        let shelves_dir = super::shelve_store::shelves_dir(repo);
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

#[cfg(test)]
mod tests;
