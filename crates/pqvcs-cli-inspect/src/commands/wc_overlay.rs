//! Shared read-only working-copy overlay resolution for inspection commands.
//!
//! Resolves a target revset under [`LockMode::Read`](crate::repo::LockMode::Read)
//! against an ephemeral [`ScanOverlayStore`] and only scans the working copy
//! (scoped to `path_scope`) when the revset directly targets `@`.

use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_cli_engine::revset::resolve_with_metadata_lazy_prefs;
use pqvcs_cli_git::git::colocate::BridgeConfig;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::save::print_snapshot_warnings;
use super::RunContext;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::overlay::ScanOverlayStore;
use pqvcs_cli_engine::wc::scan::scan_revision_with_store_scoped;

/// A revision resolved against an ephemeral read-only [`ScanOverlayStore`].
pub(crate) struct ResolvedReadOnlyRevision<'a> {
    /// Ephemeral overlay store backed by `repo.store()`, holding any scanned
    /// working-copy objects without writing to `.ord/objects`.
    pub(crate) overlay: ScanOverlayStore<'a>,
    /// Effective revision ID to inspect (ephemeral working-copy revision when
    /// `@` had unsaved edits, otherwise the persisted revision ID).
    pub(crate) rev_id: ObjectId,
    /// When a live working-copy scan produced an ephemeral revision different
    /// from the persisted `@`, holds the persisted `@` revision ID so callers
    /// can resolve creator provenance from the operation log.
    pub(crate) persisted_wc_rev_id: Option<ObjectId>,
}

/// Resolves `revision` (defaulting to `@`) into a read-only [`ScanOverlayStore`].
///
/// Only runs [`scan_revision_with_store_scoped`] when the revset directly
/// targets `@`. Emits scan warnings in non-JSON mode via
/// [`print_snapshot_warnings`]. When `known_bridge` is `Some(None)` (already
/// probed as a plain repository), skips re-probing `.ord/git/config`.
pub(crate) fn resolve_read_only_revision<'a>(
    repo: &'a Repo,
    idx: &OpIndex,
    ctx: &RunContext,
    revision: Option<&str>,
    path_scope: &[Vec<u8>],
    known_bridge: Option<Option<BridgeConfig>>,
) -> Result<ResolvedReadOnlyRevision<'a>, CliError> {
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let persisted_view = idx
        .current_view()
        .map(|view_id| View::decode(&overlay.get(view_id)?).map_err(KernelError::from))
        .transpose()?;
    let rev_expr = revision.unwrap_or("@");
    let resolved = resolve_with_metadata_lazy_prefs(
        repo,
        &overlay,
        idx,
        persisted_view.as_ref(),
        rev_expr,
        || ctx.layered_preferences(Some(repo.dir())),
    )?;

    let (rev_id, persisted_wc_rev_id) = if resolved.targets_working_copy {
        let scan = match known_bridge {
            Some(None) => {
                let rules = GitWcRules {
                    ignore_case: repo.config().case_insensitive,
                    excludes: Some(Vec::new()),
                    ..GitWcRules::default()
                };
                pqvcs_cli_wc::wc::scan::scan_revision_with_store_scoped(
                    repo,
                    idx,
                    &[],
                    path_scope,
                    &overlay,
                    rules,
                )?
            }
            _ => scan_revision_with_store_scoped(repo, idx, &[], path_scope, &overlay)?,
        };
        if !ctx.is_json() {
            print_snapshot_warnings(ctx, &scan.report);
        }
        match scan.changed {
            Some((_, new_wc_id)) => (new_wc_id, Some(resolved.id)),
            None => (resolved.id, None),
        }
    } else {
        (resolved.id, None)
    };

    Ok(ResolvedReadOnlyRevision {
        overlay,
        rev_id,
        persisted_wc_rev_id,
    })
}
