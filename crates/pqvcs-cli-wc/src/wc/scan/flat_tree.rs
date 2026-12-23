//! Post-scan `EmptyDirs::Omit` flat-tree capture and scan wrappers.

use std::collections::BTreeMap;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::state::{Entry, WcState};
use crate::wc::tree::TreeCache;

use super::{
    record_scan_returning_state, scan_revision_with_rules,
    scan_revision_with_store_and_rules_inner, RevisionScan, SnapshotReport,
};

/// Same as [`super::snapshot_with`], using caller-supplied [`GitWcRules`] and optional
/// cached [`WcState`], returning the saved [`WcState`] alongside the report.
pub fn snapshot_with_rules(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<(SnapshotReport, WcState), CliError> {
    let scan = scan_revision_with_rules(
        repo,
        idx,
        include,
        preserve_conflicts,
        git_rules,
        cached_wc_state,
    )?;
    record_scan_returning_state(repo, idx, signer, scan)
}

/// Same as [`snapshot_with_rules`], also returning the post-scan root tree
/// [`ObjectId`] and its `EmptyDirs::Omit` flattened entries for downstream
/// reuse in the same command.
#[allow(clippy::type_complexity)]
pub fn snapshot_with_rules_and_flat_tree(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<
    (
        SnapshotReport,
        WcState,
        (ObjectId, BTreeMap<Vec<u8>, Entry>),
    ),
    CliError,
> {
    let batch = repo.store().batch();
    let mut flat_tree = None;
    let scan = scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        preserve_conflicts,
        &batch,
        None,
        git_rules,
        cached_wc_state,
        Some(&mut flat_tree),
    )?;
    batch.finish()?;
    let (report, state) = record_scan_returning_state(repo, idx, signer, scan)?;
    let flat_tree = flat_tree.ok_or(KernelError::InvalidParams(
        "working-copy scan did not produce a flattened tree",
    ))?;
    Ok((report, state, flat_tree))
}

/// Full working-copy scan over a caller-supplied object store and [`GitWcRules`].
#[allow(clippy::too_many_arguments)]
pub fn scan_revision_with_store_and_rules(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        preserve_conflicts,
        scan_store,
        change_time,
        git_rules,
        cached_wc_state,
        None,
    )
}

/// Same as [`scan_revision_with_store_and_rules`], optionally capturing the
/// post-scan root tree [`ObjectId`] and its `EmptyDirs::Omit` flattened entries.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn scan_revision_with_store_and_rules_with_flat_tree(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    preserve_conflicts: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    change_time: Option<u64>,
    git_rules: GitWcRules,
    cached_wc_state: Option<WcState>,
    flat_tree_out: Option<&mut Option<(ObjectId, BTreeMap<Vec<u8>, Entry>)>>,
) -> Result<RevisionScan, CliError> {
    scan_revision_with_store_and_rules_inner(
        repo,
        idx,
        include,
        preserve_conflicts,
        scan_store,
        change_time,
        git_rules,
        cached_wc_state,
        flat_tree_out,
    )
}

/// Removes empty-directory markers from an `EmptyDirs::Keep` flattened map so
/// it matches `EmptyDirs::Omit` semantics while preserving opaque non-tree
/// `EntryKind::Directory` entries.
pub(super) fn omit_empty_dirs(
    tree_cache: &mut TreeCache<'_>,
    entries: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    let mut empty_dirs = Vec::new();
    for (path, entry) in entries.iter() {
        if entry.kind == EntryKind::Directory && tree_cache.is_empty_dir_entry(entry)? {
            empty_dirs.push(path.clone());
        }
    }
    for path in empty_dirs {
        entries.remove(&path);
    }
    Ok(())
}
