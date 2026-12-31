//! Bounded, portable storage abstraction.
//!
//! `StorageFs` is deliberately not `std::fs`. It is a small compare-and-publish
//! boundary that a host adapter can implement with ordinary files, a storage
//! service, or a deterministic simulation. Paths are validated relative byte
//! paths; adapters must map them under one configured root and must not treat
//! them as host paths directly.

use crate::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_error::error::{
    BackendError, BackendErrorKind, DomainError, RefusalReason, StorageFailure,
};

mod bounded_read;
use bounded_read::read_object_bounded_default;
#[cfg(test)]
use bounded_read::{read_bounded_object, read_bounded_object_with_scratch};
#[doc(hidden)]
pub use bounded_read::{
    verify_bounded_object_equals, BoundedReadError, BoundedReadOptions, OutOfRangePolicy,
};

/// Maximum number of path segments accepted by [`StoragePath`].
pub const MAX_STORAGE_SEGMENTS: usize = 16;
/// Maximum length of one path segment in bytes.
pub const MAX_STORAGE_SEGMENT_BYTES: usize = 128;
/// Maximum encoded storage-path length in bytes.
pub const MAX_STORAGE_PATH_BYTES: usize = 1024;
/// Default maximum object size accepted by [`BoundedStorageFs`].
pub const DEFAULT_MAX_OBJECT_BYTES: usize = 16_777_216;

/// A relative storage path made of nonempty non-traversing byte segments.
///
/// The empty path is the storage root and is valid for `sync_dir` only. File
/// operations validate that the path is not root at the adapter boundary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StoragePath {
    segments: Vec<Vec<u8>>,
    encoded_len: usize,
}

impl StoragePath {
    /// The storage root.
    pub fn root() -> Self {
        Self {
            segments: Vec::new(),
            encoded_len: 0,
        }
    }

    /// Parses `/`-separated relative path bytes. Empty input is the root.
    ///
    /// Rejects absolute-looking leading separators, empty segments, `.` and
    /// `..`, backslash, NUL and ASCII control bytes. Validation is byte-wise
    /// so behavior does not change between Linux and Windows adapters.
    pub fn parse(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.is_empty() {
            return Ok(Self::root());
        }
        if bytes.len() > MAX_STORAGE_PATH_BYTES {
            return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
        }
        let mut segments = Vec::new();
        for segment in bytes.split(|byte| *byte == b'/') {
            if segment.is_empty()
                || segment == b"."
                || segment == b".."
                || segment.len() > MAX_STORAGE_SEGMENT_BYTES
                || segment
                    .iter()
                    .any(|byte| *byte == b'\\' || *byte == 0 || *byte < 0x20)
            {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
            segments.push(segment.to_vec());
            if segments.len() > MAX_STORAGE_SEGMENTS {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
        }
        Ok(Self::from_valid_segments(segments))
    }

    fn from_valid_segments(segments: Vec<Vec<u8>>) -> Self {
        let segment_bytes = segments
            .iter()
            .fold(0usize, |total, segment| total.saturating_add(segment.len()));
        let separators = segments.len().saturating_sub(1);
        Self {
            segments,
            encoded_len: segment_bytes.saturating_add(separators),
        }
    }

    /// Whether this is the storage root.
    pub fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    /// Path segments in order.
    pub fn segments(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.segments.iter().map(Vec::as_slice)
    }

    /// Encoded relative-path length in bytes.
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    /// The parent directory, or root when this path has no parent.
    pub fn parent(&self) -> Self {
        let mut segments = self.segments.clone();
        segments.pop();
        Self::from_valid_segments(segments)
    }

    /// Whether `self` begins with all segments of `prefix`.
    pub fn starts_with(&self, prefix: &Self) -> bool {
        self.segments.starts_with(&prefix.segments)
    }

    /// Encodes the path with `/` separators. The root encodes as empty bytes.
    pub fn as_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len);
        for (index, segment) in self.segments.iter().enumerate() {
            if index != 0 {
                out.push(b'/');
            }
            out.extend_from_slice(segment);
        }
        out
    }
}

/// A fencing token supplied by the lease or epoch machinery outside the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FenceToken(u64);

impl FenceToken {
    /// Wraps a token value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The token value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Atomic publication precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishMode {
    /// Publish only if no object exists at the path.
    NoReplace,
    /// Replace only if the current object has exactly this generation and
    /// fence token. Both comparisons are mandatory; neither is a hint.
    ReplaceExpected {
        /// Expected current generation.
        generation: u64,
        /// Expected current fence token.
        fence: FenceToken,
    },
}

/// Receipt for a successful atomic publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishReceipt {
    /// Generation assigned to the newly published object.
    pub generation: u64,
    /// Fence token now associated with the object.
    pub fence: FenceToken,
}

/// Current compare-and-publish metadata for one stored object.
///
/// The generation and fence are opaque ordering values. A caller uses them
/// only as the preconditions of a later [`PublishMode::ReplaceExpected`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageObjectMetadata {
    /// Current object generation.
    pub generation: u64,
    /// Fence token currently associated with the object.
    pub fence: FenceToken,
}

/// Per-item outcome of [`StorageFs::create_exclusive_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateExclusiveOutcome {
    /// A new object was created at the path.
    Created,
    /// An object already existed at the path and was left untouched.
    AlreadyExists,
}

/// The bounded storage contract used by the sans-I/O core.
///
/// Implementations must preserve these semantics:
///
/// - `read_at` writes at most `buf.len()` bytes and returns the count written;
///   a short count at end of object is valid.
/// - `create_exclusive` fails with [`StorageFailure::AlreadyExists`] rather
///   than replacing or truncating an existing object.
/// - `publish` is atomic with respect to readers and honors [`PublishMode`]
///   comparisons before replacement.
/// - `sync_dir` makes prior creates and publishes in that directory durable
///   before returning success.
pub trait StorageFs {
    /// Maximum buffer size accepted by one `read_at` call.
    fn max_read_bytes(&self) -> usize {
        usize::MAX
    }

    /// Maximum object size supported by this adapter.
    fn max_object_bytes(&self) -> usize {
        DEFAULT_MAX_OBJECT_BYTES
    }

    /// Reads bytes at `offset` into `buf`, returning the count read.
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure>;

    /// Reads an object (or bounded prefix/tail starting at `start_offset`)
    /// with an upper bound of `max_bytes`.
    ///
    /// When `stop_at_limit` is `false`, objects extending beyond
    /// `start_offset + max_bytes` fail with [`BoundedReadError::SizeLimitExceeded`].
    /// When `stop_at_limit` is `true`, reading stops cleanly once `max_bytes`
    /// bytes have been read.
    ///
    /// The default implementation delegates to `read_bounded_object` using
    /// adaptive chunk sizing (`8 KiB` escalating to [`StorageFs::max_read_bytes`])
    /// and `stop_on_short_read = true`.
    fn read_object_bounded(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        read_object_bounded_default(self, path, start_offset, max_bytes, stop_at_limit)
    }

    /// Returns the current compare-and-publish metadata for `path`.
    ///
    /// Metadata reads are linearized with byte reads and publications. A
    /// compare-and-publish update must sample metadata before reading object
    /// bytes; if another writer wins before publication, the generation or
    /// fence comparison fails and the update can be retried.
    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure>;

    /// Creates a new object with exactly `bytes`, never replacing an object.
    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure>;

    /// Creates multiple new objects exclusively, never replacing an existing
    /// object.
    ///
    /// Returns one [`CreateExclusiveOutcome`] per input item in input order.
    /// An existing object at one path is reported as
    /// [`CreateExclusiveOutcome::AlreadyExists`] rather than aborting the
    /// batch, allowing callers to verify existing immutable bytes and fail
    /// closed on conflicts. Any other storage failure aborts the call and is
    /// returned as `Err`.
    ///
    /// The default implementation loops over [`StorageFs::create_exclusive`].
    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            match self.create_exclusive(path, bytes) {
                Ok(()) => outcomes.push(CreateExclusiveOutcome::Created),
                Err(StorageFailure::AlreadyExists) => {
                    outcomes.push(CreateExclusiveOutcome::AlreadyExists);
                }
                Err(failure) => return Err(failure),
            }
        }
        Ok(outcomes)
    }

    /// Atomically publishes `bytes` under the no-replace or compare-and-replace
    /// precondition selected by `mode`.
    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure>;

    /// Durably synchronizes the named directory. [`StoragePath::root`] names
    /// the adapter root.
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure>;

    /// Durably synchronizes multiple directories.
    ///
    /// The default implementation loops over [`StorageFs::sync_dir`].
    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        for path in paths {
            self.sync_dir(path)?;
        }
        Ok(())
    }

    /// Lists stored object paths matching `prefix` (all stored paths when
    /// `prefix` is [`StoragePath::root`]), returning at most `max_entries`
    /// paths in deterministic [`StoragePath`] order.
    ///
    /// Adapters that do not support prefix listing return `Ok(None)` so callers
    /// can fall back to explicit probing. Adapters that do support prefix
    /// listing must return [`StorageFailure::BoundsExceeded`] if more than
    /// `max_entries` paths match `prefix`.
    fn list_prefix(
        &mut self,
        _prefix: &StoragePath,
        _max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        Ok(None)
    }
}

/// Byte and path limits enforced before any storage backend is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageBounds {
    max_read_bytes: usize,
    max_object_bytes: usize,
    max_path_bytes: usize,
}

impl StorageBounds {
    /// Constructs nonzero bounds.
    pub fn new(
        max_read_bytes: usize,
        max_object_bytes: usize,
        max_path_bytes: usize,
    ) -> Result<Self, DomainError> {
        if max_read_bytes == 0 || max_object_bytes == 0 || max_path_bytes == 0 {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self {
                max_read_bytes,
                max_object_bytes,
                max_path_bytes,
            })
        }
    }

    /// Conservative defaults suitable for interface tests, not a production sizing.
    pub fn interface_default() -> Self {
        Self {
            max_read_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_path_bytes: MAX_STORAGE_PATH_BYTES,
        }
    }

    /// Maximum bytes accepted for one read.
    pub const fn max_read_bytes(self) -> usize {
        self.max_read_bytes
    }

    /// Maximum bytes accepted for one created or published object.
    pub const fn max_object_bytes(self) -> usize {
        self.max_object_bytes
    }

    /// Maximum encoded path bytes.
    pub const fn max_path_bytes(self) -> usize {
        self.max_path_bytes
    }
}

/// A storage adapter wrapper that enforces [`StorageBounds`] before dispatch.
///
/// This wrapper is deliberately part of the core: a backend must not be given
/// an oversized read, object or path even when the backend itself is trusted.
#[derive(Debug, Clone)]
pub struct BoundedStorageFs<T> {
    inner: T,
    bounds: StorageBounds,
}

impl<T> BoundedStorageFs<T> {
    /// Wraps `inner` with `bounds`.
    pub const fn new(inner: T, bounds: StorageBounds) -> Self {
        Self { inner, bounds }
    }

    /// The configured bounds.
    pub const fn bounds(&self) -> StorageBounds {
        self.bounds
    }

    /// Borrows the wrapped adapter.
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    /// Mutably borrows the wrapped adapter.
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    fn check_path(&self, path: &StoragePath) -> Result<(), StorageFailure> {
        if path.encoded_len() > self.bounds.max_path_bytes() {
            return Err(StorageFailure::BoundsExceeded);
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn check_file_path(&self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.check_path(path)?;
        if path.is_root() {
            return Err(StorageFailure::InvalidPath);
        }
        Ok(())
    }

    fn check_object(&self, bytes: &[u8]) -> Result<(), StorageFailure> {
        if bytes.len() > self.bounds.max_object_bytes() {
            return Err(StorageFailure::BoundsExceeded);
        }
        Ok(())
    }
}

impl<T: SeamAdapter> SeamAdapter for BoundedStorageFs<T> {
    const ADAPTER_KIND: AdapterKind = T::ADAPTER_KIND;
}

impl<T: StorageFs> StorageFs for BoundedStorageFs<T> {
    fn max_read_bytes(&self) -> usize {
        self.bounds.max_read_bytes()
    }

    fn max_object_bytes(&self) -> usize {
        self.bounds.max_object_bytes()
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.check_file_path(path)?;
        if buf.len() > self.bounds.max_read_bytes() {
            return Err(StorageFailure::BoundsExceeded);
        }
        let count = self.inner.read_at(path, offset, buf)?;
        if count > buf.len() {
            return Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        }
        Ok(count)
    }

    fn read_object_bounded(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        self.check_file_path(path)
            .map_err(BoundedReadError::Storage)?;
        let bound_max_read = self.bounds.max_read_bytes();
        let bound_max_object = self.bounds.max_object_bytes();
        let effective_limit = max_bytes.min(bound_max_object);
        let object_capped = max_bytes > bound_max_object;
        let bytes = if bound_max_read < self.inner.max_read_bytes()
            && (effective_limit > bound_max_read
                || (!stop_at_limit && effective_limit == bound_max_read))
        {
            match read_object_bounded_default(
                self,
                path,
                start_offset,
                effective_limit,
                stop_at_limit,
            ) {
                Ok(bytes) => bytes,
                Err(BoundedReadError::SizeLimitExceeded { .. }) if object_capped => {
                    return Err(BoundedReadError::Storage(StorageFailure::BoundsExceeded));
                }
                Err(err) => return Err(err),
            }
        } else {
            match self
                .inner
                .read_object_bounded(path, start_offset, effective_limit, stop_at_limit)
            {
                Ok(bytes) => bytes,
                Err(BoundedReadError::SizeLimitExceeded { .. }) if object_capped => {
                    return Err(BoundedReadError::Storage(StorageFailure::BoundsExceeded));
                }
                Err(err) => return Err(err),
            }
        };
        if bytes.len() > effective_limit {
            return Err(BoundedReadError::ProtocolCountViolation {
                bytes_read: bytes.len(),
            });
        }
        Ok(bytes)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.check_file_path(path)?;
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.check_file_path(path)?;
        self.check_object(bytes)?;
        self.inner.create_exclusive(path, bytes)
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        for (path, bytes) in items {
            self.check_file_path(path)?;
            self.check_object(bytes)?;
        }
        let outcomes = self.inner.create_exclusive_batch(items)?;
        if outcomes.len() != items.len() {
            return Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        }
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.check_file_path(path)?;
        self.check_object(bytes)?;
        self.inner.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.check_path(path)?;
        self.inner.sync_dir(path)
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        for path in paths {
            self.check_path(path)?;
        }
        self.inner.sync_dirs(paths)
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.check_path(prefix)?;
        let Some(entries) = self.inner.list_prefix(prefix, max_entries)? else {
            return Ok(None);
        };
        if entries.len() > max_entries {
            return Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        }
        Ok(Some(entries))
    }
}

impl<T: StorageFs + ?Sized> StorageFs for &mut T {
    fn max_read_bytes(&self) -> usize {
        (**self).max_read_bytes()
    }

    fn max_object_bytes(&self) -> usize {
        (**self).max_object_bytes()
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        (**self).read_at(path, offset, buf)
    }

    fn read_object_bounded(
        &mut self,
        path: &StoragePath,
        start_offset: u64,
        max_bytes: usize,
        stop_at_limit: bool,
    ) -> Result<Vec<u8>, BoundedReadError> {
        (**self).read_object_bounded(path, start_offset, max_bytes, stop_at_limit)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        (**self).stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        (**self).create_exclusive(path, bytes)
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        (**self).create_exclusive_batch(items)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        (**self).publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        (**self).sync_dir(path)
    }

    fn sync_dirs(&mut self, paths: &[&StoragePath]) -> Result<(), StorageFailure> {
        (**self).sync_dirs(paths)
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        (**self).list_prefix(prefix, max_entries)
    }
}

/// Storage seam extended with `(generation, fence)` metadata reads for floor custody.
pub trait FloorStorageFs: StorageFs {
    /// Returns `(generation, fence)` for an existing object.
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure>;
}

impl<T: FloorStorageFs> FloorStorageFs for BoundedStorageFs<T> {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.check_file_path(path)?;
        self.inner().object_metadata(path)
    }
}

impl<T: FloorStorageFs + ?Sized> FloorStorageFs for &mut T {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        (**self).object_metadata(path)
    }
}

/// Durable storage seam for staged and published hosted proof archive packages.
pub trait HostedArchiveStore: std::fmt::Debug {
    /// Stages the complete package beside its final subject.
    fn stage_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure>;
    /// Flushes the staged package bytes.
    fn sync_staged_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Independently reads the complete staged package.
    fn read_staged_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure>;
    /// Publishes the staged package only when the subject is absent.
    /// Returns `false` on a lost no-replace race.
    fn publish_package_no_replace(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure>;
    /// Synchronizes the parent namespace entry after publication.
    fn sync_package_parent(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Independently reads the complete published package.
    fn read_published_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure>;
    /// Independently reads multiple complete published packages in caller order.
    ///
    /// Implementations may batch the underlying storage reads on a single
    /// connection. Returns one entry per requested `proof_id` in the exact
    /// order provided, including when `proof_ids` is empty or contains
    /// duplicates.
    fn read_published_packages(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_ids: &[[u8; 48]],
    ) -> Result<Vec<Vec<u8>>, StorageFailure> {
        let mut out = Vec::with_capacity(proof_ids.len());
        for proof_id in proof_ids {
            out.push(self.read_published_package(scope, proof_id)?);
        }
        Ok(out)
    }
    /// Purges the package for an approved expiry deletion job.
    fn delete_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Publishes an immutable export package only when absent (or identical).
    /// Returns `false` on a lost no-replace race with different bytes.
    fn publish_export_no_replace(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure>;
    /// Independently reads the complete published export package by its digest.
    fn read_export_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure>;
    /// Purges a published export package for an approved expiry deletion job.
    fn delete_export_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Purges a batch of expired proof packages and invalidated export packages
    /// for an approved expiry deletion job.
    ///
    /// Production stores override this to execute all deletions in a single
    /// durable transaction. The default implementation delegates to
    /// [`Self::delete_package`] and [`Self::delete_export_package`] so existing
    /// in-memory and test stores remain compatible.
    fn purge_archive_batch(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_ids: &[[u8; 48]],
        export_digests: &[[u8; 48]],
    ) -> Result<(), StorageFailure> {
        for proof_id in proof_ids {
            self.delete_package(scope, proof_id)?;
        }
        for export_digest in export_digests {
            self.delete_export_package(scope, export_digest)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod bounded_read_tests;
#[cfg(test)]
mod tests;
