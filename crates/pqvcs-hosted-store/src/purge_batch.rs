use std::collections::BTreeSet;

use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_wire::hosted_enrollment::HostedScope;

use crate::export_batch::EXPORT_OBJECT_WRITE_BATCH_MAX_ROWS;
use crate::pool::DurableTx;
use crate::{prefix_range_bounds, PgHostedStore};

pub(crate) fn archive_package_path(
    phase: &str,
    id: &[u8; 48],
) -> Result<StoragePath, StorageFailure> {
    let p = format!("archive/{phase}/{}", hex::encode(id));
    StoragePath::parse(p.as_bytes()).map_err(|_| StorageFailure::InvalidPath)
}

impl PgHostedStore {
    pub(crate) fn delete_package_impl(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        let staged = self.package_path("staged", id)?.as_bytes();
        let published = self.package_path("published", id)?.as_bytes();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        tx.execute(
            "DELETE FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path IN ($2,$3)",
            &[&&self.scope_key[..], &staged, &published],
        )?;
        tx.commit()
    }

    pub(crate) fn delete_export_package_impl(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        let base = self.package_path("export", export_digest)?.as_bytes();
        let (lower, upper) = prefix_range_bounds(&base);
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        tx.execute(
            "DELETE FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND (path=$2 OR (path>=$3 AND path<$4))",
            &[&&self.scope_key[..], &base, &lower, &upper],
        )?;
        tx.commit()
    }

    pub(crate) fn purge_archive_batch_impl(
        &mut self,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
        export_digests: &[[u8; 48]],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        if proof_ids.is_empty() && export_digests.is_empty() {
            return Ok(());
        }
        let scope_key = self.scope_key;
        let timeout = self.config.statement_timeout;
        let mut client = self.checkout()?;
        purge_archive_batch_with(&scope_key, proof_ids, export_digests, || {
            client.begin_durable(timeout)
        })
    }
}

/// Maximum number of paths or prefix ranges bound per batched `objects` DELETE statement.
pub(crate) const ARCHIVE_PURGE_BATCH_MAX_ROWS: usize = EXPORT_OBJECT_WRITE_BATCH_MAX_ROWS;

pub(crate) const DELETE_OBJECT_PATHS_BATCH_SQL: &str =
    "DELETE FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path=ANY($2::bytea[])";

pub(crate) const DELETE_OBJECT_PREFIX_RANGES_BATCH_SQL: &str =
    "DELETE FROM pqvcs_hosted_store.objects o \
     USING unnest($2::bytea[],$3::bytea[]) AS r(lower_bound,upper_bound) \
     WHERE o.scope_key=$1 AND o.path>=r.lower_bound AND o.path<r.upper_bound";

/// Minimal delete-side SQL transaction boundary for archive expiry purges so
/// production PostgreSQL execution and unit tests exercise the exact same
/// short-circuiting, deduplication, bounded slice chunking, and single-commit
/// transaction flow.
pub(crate) trait ArchivePurgeTx {
    fn delete_object_paths_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[&[u8]],
    ) -> Result<u64, StorageFailure>;

    fn delete_object_prefix_ranges_batch(
        &mut self,
        scope_key: &[u8; 48],
        lower_bounds: &[&[u8]],
        upper_bounds: &[&[u8]],
    ) -> Result<u64, StorageFailure>;

    fn commit(self) -> Result<(), StorageFailure>;
}

impl ArchivePurgeTx for DurableTx<'_> {
    fn delete_object_paths_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[&[u8]],
    ) -> Result<u64, StorageFailure> {
        self.execute(DELETE_OBJECT_PATHS_BATCH_SQL, &[&&scope_key[..], &paths])
    }

    fn delete_object_prefix_ranges_batch(
        &mut self,
        scope_key: &[u8; 48],
        lower_bounds: &[&[u8]],
        upper_bounds: &[&[u8]],
    ) -> Result<u64, StorageFailure> {
        self.execute(
            DELETE_OBJECT_PREFIX_RANGES_BATCH_SQL,
            &[&&scope_key[..], &lower_bounds, &upper_bounds],
        )
    }

    fn commit(self) -> Result<(), StorageFailure> {
        DurableTx::commit(self)
    }
}

struct ArchivePurgePlan {
    exact_paths: Vec<Vec<u8>>,
    prefix_ranges: Vec<(Vec<u8>, Vec<u8>)>,
}

fn build_archive_purge_plan(
    proof_ids: &[[u8; 48]],
    export_digests: &[[u8; 48]],
) -> Result<ArchivePurgePlan, StorageFailure> {
    let mut seen_proofs = BTreeSet::new();
    let mut exact_paths = Vec::with_capacity(
        proof_ids
            .len()
            .saturating_mul(2)
            .saturating_add(export_digests.len()),
    );
    for &proof_id in proof_ids {
        if !seen_proofs.insert(proof_id) {
            continue;
        }
        exact_paths.push(archive_package_path("staged", &proof_id)?.as_bytes());
        exact_paths.push(archive_package_path("published", &proof_id)?.as_bytes());
    }

    let mut seen_exports = BTreeSet::new();
    let mut prefix_ranges = Vec::with_capacity(export_digests.len());
    for &export_digest in export_digests {
        if !seen_exports.insert(export_digest) {
            continue;
        }
        let base = archive_package_path("export", &export_digest)?.as_bytes();
        let range = prefix_range_bounds(&base);
        exact_paths.push(base);
        prefix_ranges.push(range);
    }

    Ok(ArchivePurgePlan {
        exact_paths,
        prefix_ranges,
    })
}

/// Executes a batched archive expiry purge inside one durable transaction:
/// 1. Short-circuits without opening a transaction when both slices are empty.
/// 2. Deduplicates proof IDs and export digests and builds all exact object
///    paths (`staged`, `published`, and `export` base paths) plus `[lower, upper)`
///    chunk prefix ranges.
/// 3. Deletes exact paths in bounded slices of at most `ARCHIVE_PURGE_BATCH_MAX_ROWS`.
/// 4. Deletes export chunk prefix ranges in bounded slices of at most
///    `ARCHIVE_PURGE_BATCH_MAX_ROWS` when `export_digests` is non-empty.
/// 5. Commits the single transaction. If any statement fails, the transaction is
///    dropped without committing (rolling back automatically).
pub(crate) fn purge_archive_batch_with<T, F>(
    scope_key: &[u8; 48],
    proof_ids: &[[u8; 48]],
    export_digests: &[[u8; 48]],
    begin_tx: F,
) -> Result<(), StorageFailure>
where
    T: ArchivePurgeTx,
    F: FnOnce() -> Result<T, StorageFailure>,
{
    if proof_ids.is_empty() && export_digests.is_empty() {
        return Ok(());
    }
    let plan = build_archive_purge_plan(proof_ids, export_digests)?;
    let mut tx = begin_tx()?;

    for chunk in plan.exact_paths.chunks(ARCHIVE_PURGE_BATCH_MAX_ROWS) {
        let path_refs: Vec<&[u8]> = chunk.iter().map(Vec::as_slice).collect();
        tx.delete_object_paths_batch(scope_key, &path_refs)?;
    }

    for chunk in plan.prefix_ranges.chunks(ARCHIVE_PURGE_BATCH_MAX_ROWS) {
        let lower_refs: Vec<&[u8]> = chunk.iter().map(|(lower, _)| lower.as_slice()).collect();
        let upper_refs: Vec<&[u8]> = chunk.iter().map(|(_, upper)| upper.as_slice()).collect();
        tx.delete_object_prefix_ranges_batch(scope_key, &lower_refs, &upper_refs)?;
    }

    tx.commit()
}

#[cfg(test)]
mod tests;
