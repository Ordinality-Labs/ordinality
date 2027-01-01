//! Shared command lifecycle hooks and cross-command primitives for `pqvcs-cli`.

pub mod agent_scope;
pub mod apply_core;
mod bridge_finish;
pub mod message;
#[cfg(test)]
mod message_tests;
pub mod remote_gate;
/// Active-bisect guard and random-bytes helper shared by CLI command crates.
pub mod bisect {
    use std::collections::BTreeMap;
    use std::path::Path;

    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::json::{
        parse_with_options, DuplicateKeyPolicy, JsonValue, LeadingZeroPolicy, NumberMode,
        ParseOptions, SurrogatePolicy,
    };
    use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

    use crate::error::CliError;
    use crate::repo::Repo;

    const STATE_FILE: &str = "bisect-state.json";
    const STATE_SCHEMA: &str = "pqvcs/bisect-state/v1";
    const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;

    const BISECT_JSON_OPTIONS: ParseOptions = ParseOptions {
        max_depth: 16,
        duplicate_keys: DuplicateKeyPolicy::Overwrite,
        surrogates: SurrogatePolicy::Reject,
        leading_zeros: LeadingZeroPolicy::Allow,
        numbers: NumberMode::I64Only,
    };

    /// Refuses a mutating command while `.ord/bisect-state.json` is active.
    ///
    /// If `.ord/bisect-state.json` exists on disk but is non-regular, oversized,
    /// non-UTF-8, or malformed JSON, returns [`CliError::CorruptLocalMetadata`]
    /// so users get actionable recovery guidance rather than a failing
    /// `ord bisect reset` hint.
    pub fn refuse_bisect_in_progress(repo: &Repo) -> Result<(), CliError> {
        if validate_state_file(repo)? {
            return Err(CliError::BisectInProgress);
        }
        Ok(())
    }

    fn validate_state_file(repo: &Repo) -> Result<bool, CliError> {
        let path = repo.workspace_dir().join(STATE_FILE);
        let bytes = match read_bounded(&path, MAX_STATE_BYTES) {
            Ok(BoundedFile::Bytes(bytes)) => bytes,
            Ok(BoundedFile::NotFound) => return Ok(false),
            Ok(BoundedFile::NotRegular) => {
                return Err(CliError::corrupt_local_metadata(
                    &path,
                    ".ord/bisect-state.json must be a regular file",
                ));
            }
            Ok(BoundedFile::TooLarge) => {
                return Err(CliError::corrupt_local_metadata(
                    &path,
                    "bisect state file exceeds maximum supported size (4 MiB)",
                ));
            }
            Err(source) => return Err(CliError::Io { path, source }),
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            CliError::corrupt_local_metadata(&path, "bisect state file is not valid UTF-8")
        })?;
        validate_json_str(&path, text)?;
        Ok(true)
    }

    fn validate_json_str(path: &Path, input: &str) -> Result<(), CliError> {
        let value = parse_with_options(input, BISECT_JSON_OPTIONS).map_err(|msg| {
            CliError::corrupt_local_metadata(path, format!("corrupt bisect state file: {msg}"))
        })?;
        let obj = value.as_object().ok_or_else(|| {
            CliError::corrupt_local_metadata(
                path,
                "corrupt bisect state file: expected top-level JSON object",
            )
        })?;

        let schema = require_str(path, obj, "schema")?;
        if schema != STATE_SCHEMA {
            return Err(CliError::corrupt_local_metadata(
                path,
                format!("unsupported bisect state schema '{schema}' (expected '{STATE_SCHEMA}')"),
            ));
        }

        require_object_id(path, obj, "original_revision")?;
        require_object_id(path, obj, "original_tree")?;
        require_object_id(path, obj, "checked_out_tree")?;
        require_object_id(path, obj, "bad")?;
        require_object_id_list(path, obj, "good")?;
        require_object_id_list(path, obj, "skipped")?;
        optional_object_id(path, obj, "current")?;
        optional_object_id(path, obj, "culprit")?;
        validate_steps(path, obj, "steps")?;
        Ok(())
    }

    fn require_str<'a>(
        path: &Path,
        obj: &'a BTreeMap<String, JsonValue>,
        key: &str,
    ) -> Result<&'a str, CliError> {
        obj.get(key).and_then(JsonValue::as_str).ok_or_else(|| {
            CliError::corrupt_local_metadata(
                path,
                format!("corrupt bisect state: missing string '{key}'"),
            )
        })
    }

    fn require_object_id(
        path: &Path,
        obj: &BTreeMap<String, JsonValue>,
        key: &str,
    ) -> Result<(), CliError> {
        let raw = require_str(path, obj, key)?;
        ObjectId::parse(raw).map(|_| ()).map_err(|_| {
            CliError::corrupt_local_metadata(
                path,
                format!("corrupt bisect state: invalid Object_ID in '{key}'"),
            )
        })
    }

    fn optional_object_id(
        path: &Path,
        obj: &BTreeMap<String, JsonValue>,
        key: &str,
    ) -> Result<(), CliError> {
        match obj.get(key) {
            None | Some(JsonValue::Null) => Ok(()),
            Some(JsonValue::String(raw)) => ObjectId::parse(raw).map(|_| ()).map_err(|_| {
                CliError::corrupt_local_metadata(
                    path,
                    format!("corrupt bisect state: invalid Object_ID in '{key}'"),
                )
            }),
            Some(_) => Err(CliError::corrupt_local_metadata(
                path,
                format!("corrupt bisect state: expected string or null for '{key}'"),
            )),
        }
    }

    fn require_object_id_list(
        path: &Path,
        obj: &BTreeMap<String, JsonValue>,
        key: &str,
    ) -> Result<(), CliError> {
        let items = obj.get(key).and_then(JsonValue::as_array).ok_or_else(|| {
            CliError::corrupt_local_metadata(
                path,
                format!("corrupt bisect state: missing array '{key}'"),
            )
        })?;
        for item in items {
            let raw = item.as_str().ok_or_else(|| {
                CliError::corrupt_local_metadata(
                    path,
                    format!("corrupt bisect state: non-string entry in array '{key}'"),
                )
            })?;
            ObjectId::parse(raw).map_err(|_| {
                CliError::corrupt_local_metadata(
                    path,
                    format!("corrupt bisect state: invalid Object_ID in array '{key}'"),
                )
            })?;
        }
        Ok(())
    }

    fn validate_steps(
        path: &Path,
        obj: &BTreeMap<String, JsonValue>,
        key: &str,
    ) -> Result<(), CliError> {
        let items = obj.get(key).and_then(JsonValue::as_array).ok_or_else(|| {
            CliError::corrupt_local_metadata(
                path,
                format!("corrupt bisect state: missing array '{key}'"),
            )
        })?;
        for item in items {
            let map = item.as_object().ok_or_else(|| {
                CliError::corrupt_local_metadata(
                    path,
                    "corrupt bisect state: step entry must be a JSON object",
                )
            })?;
            require_object_id(path, map, "revision")?;
            let verdict_str = require_str(path, map, "verdict")?;
            if !matches!(verdict_str, "good" | "bad" | "skip") {
                return Err(CliError::corrupt_local_metadata(
                    path,
                    format!("corrupt bisect state: unknown step verdict '{verdict_str}'"),
                ));
            }
            match map.get("exit_code") {
                None | Some(JsonValue::Null) | Some(JsonValue::I64(_)) => {}
                Some(_) => {
                    return Err(CliError::corrupt_local_metadata(
                        path,
                        "corrupt bisect state: step exit_code must be integer or null",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Fills `buf` with OS-provided cryptographic random bytes.
    pub fn fill_random_bytes(buf: &mut [u8]) -> Result<(), std::io::Error> {
        getrandom::fill(buf)
            .map_err(|e| std::io::Error::other(format!("random source failed: {e}")))
    }
}
#[cfg(test)]
pub(crate) use diff_core as diff;
pub mod diff_core;
pub mod difftool;
pub mod dry_run;
pub mod editor;
pub(crate) mod ext_tool;
pub mod file_blame;
pub mod file_diff;
pub mod file_search;
pub mod integrate;
pub mod log_graph;
pub mod log_helpers;
pub mod mergetool;
pub mod rebase_state;
pub mod restore_paths;
pub mod run_meta;
pub mod save_helpers;
pub mod shelve_store;
pub mod undo_engine;
pub mod undo_helpers;
pub mod workspace;

use std::path::Path;
use std::sync::OnceLock;

pub use self::bridge_finish::{
    finish, finish_sync_with_context, finish_with_context, has_colocated_git,
};

/// Runs the shared working-copy mutation preflight guards: refuses active
/// `ord bisect` sessions and active colocated Git operations.
pub fn refuse_working_copy_mutation_in_progress(repo: &Repo) -> Result<(), CliError> {
    bisect::refuse_bisect_in_progress(repo)?;
    undo_helpers::refuse_git_in_progress(repo, false)?;
    Ok(())
}

/// Reads all paths currently tracked in a colocated Git index without mutating
/// `.ord` or `.git` state.
pub fn colocated_tracked_paths_read_only(repo: &Repo) -> Result<Vec<Vec<u8>>, CliError> {
    pqvcs_cli_bridge_api::colocated_tracked_paths_read_only(repo)
}
use crate::error::CliError;
use crate::keys::{KeyStoreProvider, SignerProvider, VerifiedKeyStore};
pub use crate::ops::{open_index_read_only, open_index_write};
use crate::ops::{record_batch_coalesced_with_op_ids, CheckpointPolicy, OpIndex, PendingOp};

/// Replays `.ord/oplog` from byte 0 without consulting `.ord/opindex.cache`,
/// for read-only repository diagnostics such as `ord doctor` that must verify
/// every frame in `.ord/oplog` without mutating `.ord/oplog` or
/// `.ord/opindex.cache`.
pub fn open_index_read_only_uncached(repo: &Repo) -> Result<OpIndex, CliError> {
    let (idx, report) = OpIndex::open_read_only_uncached(repo)?;
    if report.unrecovered_tail_bytes > 0 {
        pqvcs_cli_core::helpers::write_warning(&format!(
            "the operation log ends in {} bytes of an unfinished operation, not shown; \
             the next command that writes moves them to a sidecar",
            report.unrecovered_tail_bytes
        ));
    }
    Ok(idx)
}
use crate::repo::Repo;
use crate::wc;
use crate::wc::scan::SnapshotReport;
pub use pqvcs_cli_bridge_api::BridgeContext;
use pqvcs_cli_bridge_api::{
    ExportResumePolicy, GitUnavailablePolicy, ImportSummary, StagedImportOutcome,
};
pub use pqvcs_cli_runtime::RunContext;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::KernelError;

/// Callback hook for closing dead agent runs during pre-snapshot recovery,
/// injected by the CLI facade from `pqvcs-cli-agent` so `pqvcs-cli-engine`
/// does not depend on `pqvcs-cli-agent`.
pub type DeadRunCloser =
    fn(&Repo, &mut OpIndex, &dyn KeyStoreProvider, &dyn SignerProvider) -> Result<(), CliError>;

static DEAD_RUN_CLOSER: OnceLock<DeadRunCloser> = OnceLock::new();

/// Registers the process-wide dead-run cleanup callback used by [`prepare`]
/// and [`prepare_before_snapshot`]. Subsequent calls are harmless no-ops.
pub fn register_dead_run_closer(closer: DeadRunCloser) {
    let _ = DEAD_RUN_CLOSER.set(closer);
}

/// Closes any dead agent runs via the registered CLI-facade hook.
pub fn close_dead_runs_via_hook(
    repo: &Repo,
    idx: &mut OpIndex,
    key_store: &(impl KeyStoreProvider + ?Sized),
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    if let Some(closer) = DEAD_RUN_CLOSER.get() {
        closer(
            repo,
            idx,
            &DynKeyStoreAdapter(key_store),
            &DynSignerAdapter(signer),
        )?;
    }
    Ok(())
}

struct DynKeyStoreAdapter<'a, K: KeyStoreProvider + ?Sized>(&'a K);

impl<K: KeyStoreProvider + ?Sized> KeyStoreProvider for DynKeyStoreAdapter<'_, K> {
    fn verify_for_repo(&self, repo_root: &Path) -> Result<VerifiedKeyStore<'_>, CliError> {
        self.0.verify_for_repo(repo_root)
    }
}

pub(super) struct DynSignerAdapter<'a, S: SignerProvider + ?Sized>(pub(super) &'a S);

impl<S: SignerProvider + ?Sized> SignerProvider for DynSignerAdapter<'_, S> {
    fn resolve(&self) -> Result<&crate::keys::Signer, CliError> {
        self.0.resolve()
    }

    fn verified_key_store(&self) -> Option<&VerifiedKeyStore<'_>> {
        self.0.verified_key_store()
    }
}

/// Controls whether pre-command preparation refuses when `.ord/rebase-state`
/// indicates an active interactive rebase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RebaseInProgressPolicy {
    /// Refuse commands while an interactive rebase is paused (default).
    Refuse,
    /// Permit pause-compatible commands during an active interactive rebase.
    Allow,
}

/// Pre-snapshot recovery and colocated Git import run before scanning the
/// working copy (M3 design.md, "Architecture"): retry Pending_Paths, resume a
/// pending Checkout, resume a colocated Git export, close dead Agent_Runs
/// (verifying and loading the Device_Key from `key_store` only if recovery
/// actually runs), and import from colocated Git. Key-store boundary validation
/// is deferred until an operation actually needs a device key.
pub fn prepare_before_snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
) -> Result<BridgeContext, CliError> {
    prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::Strict,
        GitUnavailablePolicy::WarnAndContinue,
        RebaseInProgressPolicy::Refuse,
        close_dead_runs_via_hook,
    )
    .map(|(_, ctx)| ctx)
}

/// Same as [`prepare_before_snapshot`], allowing pause-compatible commands
/// (`ord resolve`, `ord restore`, `ord file untrack`) to run while an
/// interactive rebase is paused.
pub fn prepare_before_snapshot_allowing_rebase(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
) -> Result<BridgeContext, CliError> {
    prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::Strict,
        GitUnavailablePolicy::WarnAndContinue,
        RebaseInProgressPolicy::Allow,
        close_dead_runs_via_hook,
    )
    .map(|(_, ctx)| ctx)
}

/// Same as [`prepare_before_snapshot`], using recovery export-resume policy
/// (`AllowRecoverySupersede`) so `ord undo` is not blocked by an unexportable
/// pending Git export.
pub fn prepare_before_snapshot_for_recovery(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
) -> Result<BridgeContext, CliError> {
    prepare_before_snapshot_with_policy(
        repo,
        idx,
        signer,
        key_store,
        ExportResumePolicy::AllowRecoverySupersede,
        GitUnavailablePolicy::WarnAndContinue,
        RebaseInProgressPolicy::Refuse,
        close_dead_runs_via_hook,
    )
    .map(|(_, ctx)| ctx)
}

#[allow(clippy::too_many_arguments)]
fn prepare_before_import_with_policy<S, K, F>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &S,
    key_store: &K,
    resume_policy: ExportResumePolicy,
    unavailable_policy: GitUnavailablePolicy,
    rebase_policy: RebaseInProgressPolicy,
    close_dead_runs: F,
) -> Result<(bool, BridgeContext), CliError>
where
    S: SignerProvider + ?Sized,
    K: KeyStoreProvider + ?Sized,
    F: FnOnce(&Repo, &mut OpIndex, &K, &S) -> Result<(), CliError>,
{
    bisect::refuse_bisect_in_progress(repo)?;
    if rebase_policy == RebaseInProgressPolicy::Refuse {
        rebase_state::refuse_rebase_in_progress(repo)?;
    }
    let (_, mut cached_state) = wc::checkout::retry_pending_with_state(repo, idx, signer)?;
    if wc::checkout::resume_report(repo, idx, signer)?.is_some() {
        cached_state = None;
    }
    let mut ctx = BridgeContext::default();
    let colocated = pqvcs_cli_bridge_api::is_colocated(repo, Some(&mut ctx));
    let dyn_signer = DynSignerAdapter(signer);
    if colocated {
        let ops_before = idx.ops().len();
        pqvcs_cli_bridge_api::resume_export(
            repo,
            idx,
            &dyn_signer,
            &mut ctx,
            resume_policy,
            unavailable_policy,
        )?;
        if idx.ops().len() != ops_before {
            cached_state = None;
        }
    }
    let ops_before = idx.ops().len();
    close_dead_runs(repo, idx, key_store, signer)?;
    if idx.ops().len() != ops_before {
        cached_state = None;
    }
    if let Some(state) = cached_state {
        ctx.set_wc_state(state);
    }
    Ok((colocated, ctx))
}

#[allow(clippy::too_many_arguments)]
fn prepare_before_snapshot_with_policy<S, K, F>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &S,
    key_store: &K,
    resume_policy: ExportResumePolicy,
    unavailable_policy: GitUnavailablePolicy,
    rebase_policy: RebaseInProgressPolicy,
    close_dead_runs: F,
) -> Result<(ImportSummary, BridgeContext), CliError>
where
    S: SignerProvider + ?Sized,
    K: KeyStoreProvider + ?Sized,
    F: FnOnce(&Repo, &mut OpIndex, &K, &S) -> Result<(), CliError>,
{
    let (colocated, mut ctx) = prepare_before_import_with_policy(
        repo,
        idx,
        signer,
        key_store,
        resume_policy,
        unavailable_policy,
        rebase_policy,
        close_dead_runs,
    )?;
    let dyn_signer = DynSignerAdapter(signer);
    let summary = if colocated {
        let ops_before = idx.ops().len();
        let summary = pqvcs_cli_bridge_api::import_before_snapshot(
            repo,
            idx,
            &dyn_signer,
            &mut ctx,
            unavailable_policy,
        )?;
        if idx.ops().len() != ops_before || !summary.is_empty() {
            ctx.invalidate_wc_state();
        }
        summary
    } else {
        ImportSummary::default()
    };
    Ok((summary, ctx))
}

#[allow(clippy::too_many_arguments)]
fn prepare_with_snapshot_policy<S, K, F>(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &S,
    key_store: &K,
    include: &[Vec<u8>],
    resume_policy: ExportResumePolicy,
    unavailable_policy: GitUnavailablePolicy,
    rebase_policy: RebaseInProgressPolicy,
    check_portability: bool,
    retention: crate::wc::tree::SnapshotRetention,
    close_dead_runs: F,
) -> Result<(SnapshotReport, ImportSummary, BridgeContext), CliError>
where
    S: SignerProvider + ?Sized,
    K: KeyStoreProvider + ?Sized,
    F: FnOnce(&Repo, &mut OpIndex, &K, &S) -> Result<(), CliError>,
{
    let (colocated, mut ctx) = prepare_before_import_with_policy(
        repo,
        idx,
        signer,
        key_store,
        resume_policy,
        unavailable_policy,
        rebase_policy,
        close_dead_runs,
    )?;
    if !colocated {
        let report = wc::scan::snapshot_with_context_options(
            repo,
            idx,
            signer,
            include,
            &mut ctx,
            check_portability,
            retention.without_attr_summaries(),
        )?;
        return Ok((report, ImportSummary::default(), ctx));
    }

    let batch = repo.store().batch();
    let mut staged = match pqvcs_cli_bridge_api::stage_import_before_snapshot(
        repo,
        idx,
        &batch,
        &mut ctx,
        unavailable_policy,
    )? {
        StagedImportOutcome::NoOp(import_summary) => {
            drop(batch);
            let report = wc::scan::snapshot_with_context_options(
                repo,
                idx,
                signer,
                include,
                &mut ctx,
                check_portability,
                retention,
            )?;
            return Ok((report, import_summary, ctx));
        }
        StagedImportOutcome::Staged(staged) => staged,
    };

    let import_mutated_wc_state = staged.wc_state.is_some();
    let cached_wc_state = staged.wc_state.take().or_else(|| ctx.take_wc_state());
    let rules = pqvcs_cli_bridge_api::git_wc_rules(repo, Some(&mut ctx))?;
    let mut scan = wc::scan::scan_revision_with_store_from_view(
        repo,
        idx,
        &staged.view_id,
        &staged.view,
        include,
        &[],
        &batch,
        None,
        rules,
        cached_wc_state,
        check_portability,
        retention,
    )?;

    // Barrier 1: flush all staged GIT_IMPORT and SNAPSHOT loose objects once.
    batch.finish()?;

    // Barrier 2: commit [GIT_IMPORT] or [GIT_IMPORT, SNAPSHOT] in one oplog append.
    let import_sync_id = staged.sync_id.clone();
    let mut pending_ops = Vec::with_capacity(2);
    pending_ops.push(PendingOp {
        op_type: op_type::GIT_IMPORT,
        view: &staged.view,
        created: std::slice::from_ref(&import_sync_id),
        second_input: None,
    });
    if let Some((ref snap_view, ref snap_rev)) = scan.changed {
        pending_ops.push(PendingOp {
            op_type: op_type::SNAPSHOT,
            view: snap_view,
            created: scan.created_or_single(snap_rev),
            second_input: None,
        });
    }
    let (op_ids, _) = record_batch_coalesced_with_op_ids(
        repo,
        idx,
        signer.resolve()?,
        &pending_ops,
        None,
        false,
        CheckpointPolicy::Write,
    )?;
    let import_op_id = op_ids
        .first()
        .ok_or(KernelError::InvalidParams(
            "coalesced import returned no op id",
        ))?
        .clone();
    if scan.changed.is_some() {
        scan.report.op = op_ids.get(1).cloned();
    }

    let import_summary = staged.summary.clone();
    staged.finish_after_commit(repo, idx, &import_op_id, &mut ctx)?;

    if import_mutated_wc_state {
        scan.state.save(repo)?;
    } else if scan.changed.is_some() || scan.save_state() {
        scan.persist_state(repo)?;
    }
    let snapshot_tree = scan.take_snapshot_tree();
    ctx.set_wc_state(scan.state);
    if let Some(tree) = snapshot_tree {
        ctx.set_snapshot_tree(tree);
    }

    Ok((scan.report, import_summary, ctx))
}

/// What every writing command does before its own work, in this order
/// (M3 design.md, "Architecture"): retry Pending_Paths, resume a pending
/// Checkout, resume a colocated Git export, close dead Agent_Runs (signed by
/// the Device_Key from `key_store`), import from colocated Git, then Snapshot.
/// `include` is `ord save --include`'s paths, relative to the root and
/// `/`-separated, and empty for every other command.
pub fn prepare(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let (report, _, ctx) = prepare_with_snapshot_policy(
        repo,
        idx,
        signer,
        key_store,
        include,
        ExportResumePolicy::Strict,
        GitUnavailablePolicy::WarnAndContinue,
        RebaseInProgressPolicy::Refuse,
        true,
        crate::wc::tree::SnapshotRetention::FOR_COLOCATED_EXPORT,
        close_dead_runs_via_hook,
    )?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], allowing pause-compatible
/// commands (`ord rebase --continue`, `ord rebase --abort`, `ord describe`,
/// `ord file track`) to proceed while an interactive rebase is paused.
pub fn prepare_allowing_rebase(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let (report, _, ctx) = prepare_with_snapshot_policy(
        repo,
        idx,
        signer,
        key_store,
        include,
        ExportResumePolicy::Strict,
        GitUnavailablePolicy::WarnAndContinue,
        RebaseInProgressPolicy::Allow,
        true,
        crate::wc::tree::SnapshotRetention::FOR_COLOCATED_EXPORT,
        close_dead_runs_via_hook,
    )?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], tailored for `ord status`:
/// skips the snapshot's `portability_warnings` pass because `collect_status`
/// computes full-repository portability warnings once over the working-copy
/// tree, and allows running while an interactive rebase is paused.
pub fn prepare_for_status(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let (report, _, ctx) = prepare_with_snapshot_policy(
        repo,
        idx,
        signer,
        key_store,
        &[],
        ExportResumePolicy::Strict,
        GitUnavailablePolicy::WarnAndContinue,
        RebaseInProgressPolicy::Allow,
        false,
        crate::wc::tree::SnapshotRetention::FOR_STATUS,
        close_dead_runs_via_hook,
    )?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], but allows recovery commands
/// (`ord undo`, `ord tag delete`) to proceed when a pending Git export is
/// blocked by an unexportable reference conflict so their replacement export
/// can supersede it.
pub fn prepare_for_recovery(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
    include: &[Vec<u8>],
) -> Result<(SnapshotReport, BridgeContext), CliError> {
    let (report, _, ctx) = prepare_with_snapshot_policy(
        repo,
        idx,
        signer,
        key_store,
        include,
        ExportResumePolicy::AllowRecoverySupersede,
        GitUnavailablePolicy::WarnAndContinue,
        RebaseInProgressPolicy::Refuse,
        true,
        crate::wc::tree::SnapshotRetention::FOR_COLOCATED_EXPORT,
        close_dead_runs_via_hook,
    )?;
    Ok((report, ctx))
}

/// Same pre-command preparation as [`prepare`], returning the Git import
/// summary for `ord git sync`.
pub fn prepare_sync(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    key_store: &(impl KeyStoreProvider + ?Sized),
    unavailable_policy: GitUnavailablePolicy,
) -> Result<(SnapshotReport, ImportSummary, BridgeContext), CliError> {
    prepare_with_snapshot_policy(
        repo,
        idx,
        signer,
        key_store,
        &[],
        ExportResumePolicy::Strict,
        unavailable_policy,
        RebaseInProgressPolicy::Refuse,
        true,
        crate::wc::tree::SnapshotRetention::FOR_COLOCATED_EXPORT,
        close_dead_runs_via_hook,
    )
}
