use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::{
    seams::{AdapterKind, SeamAdapter},
    storage::{
        BoundedReadError, CreateExclusiveOutcome, FenceToken, FloorStorageFs, HostedArchiveStore,
        PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
    },
};
use pqvcs_wire::hosted_enrollment::HostedScope;
use pqvcs_wire::sha384;

use crate::export_batch::{self, decode_chunked_export_manifest, encode_chunked_export_manifest};
use crate::helpers::{check_file, prefix_range_bounds};
use crate::read_bounded::{finalize_read_at_slice, pg_read_at_slice_bounds};
use crate::{
    PgHostedStore, CORRUPT, LIST_PREFIX_NON_EMPTY_SQL, MAX_EXPORT_BLOB_BYTES, PG_CHUNKED_EXPORT_TAG,
};

#[cfg(feature = "postgres")]
impl SeamAdapter for PgHostedStore {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
}

#[cfg(feature = "postgres")]
impl StorageFs for PgHostedStore {
    fn max_read_bytes(&self) -> usize {
        self.config.max_read_bytes
    }
    fn max_object_bytes(&self) -> usize {
        self.config.max_object_bytes
    }
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        if buf.len() > self.config.max_read_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        check_file(path)?;
        let path_bytes = path.as_bytes();
        let (start, len) = pg_read_at_slice_bounds(offset, buf.len());
        let mut fresh = self.checkout()?;
        let row = fresh
            .query_opt(
                "SELECT octet_length(c.body),substring(c.body from $3 for $4) FROM pqvcs_hosted_store.objects o JOIN pqvcs_hosted_store.chunks c ON c.scope_key=o.scope_key AND c.digest=o.digest WHERE o.scope_key=$1 AND o.path=$2",
                &[&&self.scope_key[..], &path_bytes, &start, &len],
            )?
            .ok_or(StorageFailure::NotFound)?;
        let total_len: i32 = row.get(0);
        let slice: Vec<u8> = row.get(1);
        finalize_read_at_slice(offset, total_len, &slice, buf)
    }
    fn read_object_bounded(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        self.read_object_bounded_impl(path, start_offset, max_bytes, stop_at_limit)
    }
    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        check_file(path)?;
        let mut fresh = self.checkout()?;
        self.read_object_metadata(&mut fresh, path)
            .map(|(metadata, _)| metadata)
    }
    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.publish_bytes(path, bytes, PublishMode::NoReplace)
            .map(|_| ())
    }
    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        self.create_exclusive_batch_impl(items)
    }
    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.publish_bytes(path, bytes, mode)
    }
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.barrier(path)
    }
    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        self.barriers(paths)
    }
    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        if max_entries == 0 {
            return Ok(Some(Vec::new()));
        }
        let prefix = prefix.as_bytes();
        let limit = i64::try_from(max_entries.saturating_add(1)).unwrap_or(i64::MAX);
        let mut fresh = self.checkout()?;
        let rows = if prefix.is_empty() {
            fresh.query("SELECT path FROM pqvcs_hosted_store.objects WHERE scope_key=$1 ORDER BY path LIMIT $2", &[&&self.scope_key[..], &limit])?
        } else {
            let (lower, upper) = prefix_range_bounds(&prefix);
            fresh.query(
                LIST_PREFIX_NON_EMPTY_SQL,
                &[&&self.scope_key[..], &prefix, &lower, &upper, &limit],
            )?
        };
        if rows.len() > max_entries {
            return Err(StorageFailure::BoundsExceeded);
        }
        let mut paths = Vec::with_capacity(rows.len());
        for row in rows {
            paths.push(StoragePath::parse(&row.get::<_, Vec<u8>>(0)).map_err(|_| CORRUPT)?);
        }
        Ok(Some(paths))
    }
}

#[cfg(feature = "postgres")]
impl FloorStorageFs for PgHostedStore {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        check_file(path)?;
        let mut fresh = self.checkout()?;
        self.read_object_metadata(&mut fresh, path)
            .map(|(m, _)| (m.generation, m.fence))
    }
}

#[cfg(feature = "postgres")]
impl HostedArchiveStore for PgHostedStore {
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        let path = self.package_path("staged", id)?;
        match self.create_exclusive(&path, bytes) {
            Ok(()) => Ok(()),
            Err(StorageFailure::AlreadyExists) => {
                let mut fresh = self.checkout()?;
                let (_, stored_digest) = self.read_object_metadata(&mut fresh, &path)?;
                if stored_digest == sha384(bytes) {
                    Ok(())
                } else {
                    Err(StorageFailure::AlreadyExists)
                }
            }
            Err(error) => Err(error),
        }
    }
    fn sync_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        self.barrier(&self.package_path("staged", id)?.parent())
    }
    fn read_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.ensure_scope(scope)?;
        self.read_package("staged", id)
    }
    fn publish_package_no_replace(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.ensure_scope(scope)?;
        let path = self.package_path("published", id)?;
        match self.create_exclusive(&path, bytes) {
            Ok(()) => Ok(true),
            Err(StorageFailure::AlreadyExists) => {
                let mut fresh = self.checkout()?;
                let (_, stored_digest) = self.read_object_metadata(&mut fresh, &path)?;
                if stored_digest != sha384(bytes) {
                    return Err(StorageFailure::AlreadyExists);
                }
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }
    fn sync_package_parent(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        self.barrier(&self.package_path("published", id)?.parent())
    }
    fn read_published_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.ensure_scope(scope)?;
        self.read_package("published", id)
    }
    fn read_published_packages(
        &mut self,
        scope: &HostedScope,
        ids: &[[u8; 48]],
    ) -> Result<Vec<Vec<u8>>, StorageFailure> {
        self.ensure_scope(scope)?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut paths = Vec::with_capacity(ids.len());
        for id in ids {
            let path = self.package_path("published", id)?;
            check_file(&path)?;
            paths.push(path.as_bytes());
        }
        let mut fresh = self.checkout()?;
        export_batch::read_published_packages_batch(&mut fresh, &self.scope_key, &paths)
    }
    fn delete_package(&mut self, scope: &HostedScope, id: &[u8; 48]) -> Result<(), StorageFailure> {
        self.delete_package_impl(scope, id)
    }
    fn publish_export_no_replace(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.ensure_scope(scope)?;
        if bytes.len() > MAX_EXPORT_BLOB_BYTES {
            return Err(StorageFailure::BoundsExceeded);
        }
        let path = self.package_path("export", export_digest)?;
        if bytes.len() <= self.config.max_object_bytes {
            return match self.create_exclusive(&path, bytes) {
                Ok(()) => Ok(true),
                Err(StorageFailure::AlreadyExists) => {
                    let mut fresh = self.checkout()?;
                    let (_, stored_digest) = self.read_object_metadata(&mut fresh, &path)?;
                    if stored_digest != sha384(bytes) {
                        return Err(StorageFailure::AlreadyExists);
                    }
                    Ok(true)
                }
                Err(e) => Err(e),
            };
        }
        let whole_digest = sha384(bytes);
        if whole_digest != *export_digest {
            return Err(StorageFailure::Corrupted);
        }
        let chunk_size = self.config.max_object_bytes;
        let chunks: Vec<&[u8]> = bytes.chunks(chunk_size).collect();
        let chunk_digests: Vec<[u8; 48]> = chunks.iter().map(|chunk| sha384(chunk)).collect();
        let manifest =
            encode_chunked_export_manifest(bytes.len() as u64, whole_digest, &chunk_digests)?;
        if manifest.len() > self.config.max_object_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        let manifest_digest = sha384(&manifest);
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let inserted = export_batch::publish_chunked_export_tx(
            &mut tx,
            &self.scope_key,
            export_digest,
            &path,
            &chunks,
            &chunk_digests,
            &manifest,
            manifest_digest,
        )?;
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let (_, observed_digest) = self.read_object_metadata(&mut fresh, &path)?;
        if inserted == 0 {
            if observed_digest != manifest_digest {
                return Err(StorageFailure::AlreadyExists);
            }
            return Ok(true);
        }
        if observed_digest != manifest_digest {
            return Err(StorageFailure::Corrupted);
        }
        Ok(true)
    }
    fn read_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.ensure_scope(scope)?;
        let mut fresh = self.checkout()?;
        let (bytes, _) =
            self.read_object(&mut fresh, &self.package_path("export", export_digest)?)?;
        if !bytes.starts_with(PG_CHUNKED_EXPORT_TAG) {
            return Ok(bytes);
        }
        let manifest = decode_chunked_export_manifest(&bytes)?;
        export_batch::read_chunked_export_parts(
            &mut fresh,
            &self.scope_key,
            export_digest,
            &manifest,
        )
    }
    fn delete_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.delete_export_package_impl(scope, export_digest)
    }
    fn purge_archive_batch(
        &mut self,
        scope: &HostedScope,
        proof_ids: &[[u8; 48]],
        export_digests: &[[u8; 48]],
    ) -> Result<(), StorageFailure> {
        self.purge_archive_batch_impl(scope, proof_ids, export_digests)
    }
}
