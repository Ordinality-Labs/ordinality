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

/// How [`StorageFailure::OutOfRange`] is treated during [`read_bounded_object`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum OutOfRangePolicy {
    /// Propagate `StorageFailure::OutOfRange` as an error.
    Error,
    /// Treat `StorageFailure::OutOfRange` as EOF only after at least one byte
    /// has been read (`offset != options.start_offset`).
    EofAfterStart,
    /// Treat `StorageFailure::OutOfRange` as EOF at any offset.
    EofAlways,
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

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        (**self).list_prefix(prefix, max_entries)
    }
}

/// Explicit configuration for [`read_bounded_object`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedReadOptions {
    /// Byte offset to begin reading from.
    pub start_offset: u64,
    /// Optional maximum total bytes to read from `start_offset`.
    pub max_bytes: Option<usize>,
    /// Preferred per-call chunk size in bytes.
    pub chunk_bytes: usize,
    /// Whether to clamp `chunk_bytes` to `storage.max_read_bytes()`.
    pub clamp_to_adapter_max: bool,
    /// When `true` and `max_bytes` is `Some(limit)`, stop cleanly once `limit`
    /// bytes have been read instead of treating additional bytes as an error.
    pub stop_at_limit: bool,
    /// When `true`, treat a short read (`0 < count < chunk.len()`) as EOF.
    pub stop_on_short_read: bool,
    /// How `StorageFailure::OutOfRange` is handled.
    pub out_of_range: OutOfRangePolicy,
    /// When `true`, halve the chunk size (down to 1) and retry on
    /// `StorageFailure::BoundsExceeded`.
    pub halve_on_bounds_exceeded: bool,
}

impl BoundedReadOptions {
    /// Constructs standard options starting at offset 0 with `chunk_bytes` and
    /// `max_bytes`, stopping only on `count == 0`, with no adapter clamping,
    /// prefix stop, `OutOfRange` EOF, or halving retry.
    pub const fn new(chunk_bytes: usize, max_bytes: Option<usize>) -> Self {
        Self {
            start_offset: 0,
            max_bytes,
            chunk_bytes,
            clamp_to_adapter_max: false,
            stop_at_limit: false,
            stop_on_short_read: false,
            out_of_range: OutOfRangePolicy::Error,
            halve_on_bounds_exceeded: false,
        }
    }
}

/// Successful output of [`read_bounded_object`].
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedReadOutput {
    /// Bytes read from the object.
    pub bytes: Vec<u8>,
    /// Effective chunk size in bytes after any `BoundsExceeded` halving retry.
    pub effective_chunk_bytes: usize,
}

/// Typed failure returned by [`read_bounded_object`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedReadError {
    /// `StorageFailure::NotFound` occurred at the initial read (`bytes.is_empty()`
    /// and `offset == options.start_offset`).
    NotFoundAtStart,
    /// `StorageFailure::NotFound` occurred after one or more bytes were already read.
    NotFoundMidRead,
    /// Effective read chunk size was zero (`chunk_bytes == 0` or clamped adapter
    /// `max_read_bytes() == 0`).
    ZeroReadBound,
    /// Object exceeded `max_bytes` or total length addition overflowed `usize`.
    SizeLimitExceeded {
        /// Bytes accumulated before the overflowing read.
        bytes_read: usize,
    },
    /// Byte offset arithmetic overflowed `u64` or read count could not convert to `u64`.
    OffsetOverflow {
        /// Offset prior to the overflowing addition.
        offset: u64,
    },
    /// Adapter returned a byte count greater than the supplied buffer length.
    ProtocolCountViolation {
        /// Bytes accumulated before the invalid read.
        bytes_read: usize,
    },
    /// Underlying storage failure.
    Storage(StorageFailure),
}

/// Reads an object (or bounded prefix/tail) from `storage` using chunked
/// [`StorageFs::read_at`] calls configured by `options`.
#[doc(hidden)]
pub fn read_bounded_object<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    options: BoundedReadOptions,
) -> Result<BoundedReadOutput, BoundedReadError> {
    let mut scratch = Vec::new();
    read_bounded_object_with_scratch(storage, path, options, &mut scratch)
}

/// Reads an object (or bounded prefix/tail) from `storage` using chunked
/// [`StorageFs::read_at`] calls configured by `options`, reusing `scratch` as
/// the per-chunk read buffer across calls.
#[doc(hidden)]
pub fn read_bounded_object_with_scratch<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    options: BoundedReadOptions,
    scratch: &mut Vec<u8>,
) -> Result<BoundedReadOutput, BoundedReadError> {
    let mut bytes = Vec::new();
    let mut offset = options.start_offset;
    let mut chunk_size = options.chunk_bytes;

    loop {
        if options.stop_at_limit {
            if let Some(limit) = options.max_bytes {
                if bytes.len() >= limit {
                    return Ok(BoundedReadOutput {
                        bytes,
                        effective_chunk_bytes: chunk_size,
                    });
                }
            }
        }

        let mut buf_len = if options.clamp_to_adapter_max {
            chunk_size.min(storage.max_read_bytes())
        } else {
            chunk_size
        };
        if options.stop_at_limit {
            if let Some(limit) = options.max_bytes {
                buf_len = buf_len.min(limit.saturating_sub(bytes.len()));
            }
        }
        if buf_len == 0 {
            return Err(BoundedReadError::ZeroReadBound);
        }

        if scratch.len() < buf_len {
            scratch.resize(buf_len, 0);
        }
        let Some(chunk) = scratch.get_mut(..buf_len) else {
            return Err(BoundedReadError::ZeroReadBound);
        };
        let count = match storage.read_at(path, offset, chunk) {
            Ok(count) => count,
            Err(StorageFailure::BoundsExceeded)
                if options.halve_on_bounds_exceeded && chunk_size > 1 =>
            {
                chunk_size = chunk_size.saturating_div(2).max(1);
                continue;
            }
            Err(StorageFailure::NotFound) if offset == options.start_offset && bytes.is_empty() => {
                return Err(BoundedReadError::NotFoundAtStart);
            }
            Err(StorageFailure::NotFound) => return Err(BoundedReadError::NotFoundMidRead),
            Err(StorageFailure::OutOfRange) => match options.out_of_range {
                OutOfRangePolicy::EofAlways => {
                    return Ok(BoundedReadOutput {
                        bytes,
                        effective_chunk_bytes: chunk_size,
                    });
                }
                OutOfRangePolicy::EofAfterStart if offset != options.start_offset => {
                    return Ok(BoundedReadOutput {
                        bytes,
                        effective_chunk_bytes: chunk_size,
                    });
                }
                OutOfRangePolicy::Error | OutOfRangePolicy::EofAfterStart => {
                    return Err(BoundedReadError::Storage(StorageFailure::OutOfRange));
                }
            },
            Err(failure) => return Err(BoundedReadError::Storage(failure)),
        };

        if count > buf_len {
            return Err(BoundedReadError::ProtocolCountViolation {
                bytes_read: bytes.len(),
            });
        }
        if count == 0 {
            return Ok(BoundedReadOutput {
                bytes,
                effective_chunk_bytes: chunk_size,
            });
        }
        if let Some(limit) = options.max_bytes {
            let next_len =
                bytes
                    .len()
                    .checked_add(count)
                    .ok_or(BoundedReadError::SizeLimitExceeded {
                        bytes_read: bytes.len(),
                    })?;
            if next_len > limit {
                return Err(BoundedReadError::SizeLimitExceeded {
                    bytes_read: bytes.len(),
                });
            }
        }
        let Some(source) = scratch.get(..count) else {
            return Err(BoundedReadError::ProtocolCountViolation {
                bytes_read: bytes.len(),
            });
        };
        let count_u64 =
            u64::try_from(count).map_err(|_| BoundedReadError::OffsetOverflow { offset })?;
        let next_offset = offset
            .checked_add(count_u64)
            .ok_or(BoundedReadError::OffsetOverflow { offset })?;

        bytes
            .try_reserve(count)
            .map_err(|_| BoundedReadError::Storage(StorageFailure::BoundsExceeded))?;
        bytes.extend_from_slice(source);
        offset = next_offset;

        if options.stop_on_short_read && count < buf_len {
            return Ok(BoundedReadOutput {
                bytes,
                effective_chunk_bytes: chunk_size,
            });
        }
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
}

#[cfg(test)]
mod tests {
    use super::*;

    type ScriptedStep = Box<dyn FnMut(u64, &mut [u8]) -> Result<usize, StorageFailure>>;

    struct ScriptedStorage {
        max_read: usize,
        steps: std::collections::VecDeque<ScriptedStep>,
        seen_calls: Vec<(u64, usize)>,
    }

    impl ScriptedStorage {
        fn new(max_read: usize) -> Self {
            Self {
                max_read,
                steps: std::collections::VecDeque::new(),
                seen_calls: Vec::new(),
            }
        }

        fn push_step<F>(&mut self, step: F)
        where
            F: FnMut(u64, &mut [u8]) -> Result<usize, StorageFailure> + 'static,
        {
            self.steps.push_back(Box::new(step));
        }

        fn push_bytes(&mut self, data: &'static [u8]) {
            self.push_step(move |_offset, buf| {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            });
        }

        fn push_err(&mut self, err: StorageFailure) {
            self.push_step(move |_offset, _buf| Err(err));
        }
    }

    impl StorageFs for ScriptedStorage {
        fn max_read_bytes(&self) -> usize {
            self.max_read
        }

        fn read_at(
            &mut self,
            _path: &StoragePath,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            self.seen_calls.push((offset, buf.len()));
            match self.steps.pop_front() {
                Some(mut step) => step(offset, buf),
                None => Ok(0),
            }
        }

        fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn create_exclusive(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            Ok(())
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Ok(PublishReceipt {
                generation: 1,
                fence: FenceToken::new(1),
            })
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    fn test_path() -> StoragePath {
        StoragePath::parse(b"test/object").unwrap()
    }

    #[test]
    fn reads_multi_chunk_with_start_offset_and_unbounded() {
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_bytes(b"abcd");
        storage.push_bytes(b"ef");
        storage.push_bytes(b"");

        let mut opts = BoundedReadOptions::new(4, None);
        opts.start_offset = 10;
        let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
        assert_eq!(out.bytes, b"abcdef");
        assert_eq!(out.effective_chunk_bytes, 4);
        assert_eq!(storage.seen_calls, vec![(10, 4), (14, 4), (16, 4)]);
    }

    #[test]
    fn stop_on_short_read_terminates_without_trailing_zero_read() {
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_bytes(b"abcd");
        storage.push_bytes(b"ef");
        storage.push_err(StorageFailure::Busy);

        let mut opts = BoundedReadOptions::new(4, Some(10));
        opts.stop_on_short_read = true;
        let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
        assert_eq!(out.bytes, b"abcdef");
        assert_eq!(storage.seen_calls, vec![(0, 4), (4, 4)]);
    }

    #[test]
    fn clamp_to_adapter_max_and_zero_read_bound() {
        let mut storage = ScriptedStorage::new(3);
        storage.push_bytes(b"abc");
        storage.push_bytes(b"de");

        let mut opts = BoundedReadOptions::new(8, Some(10));
        opts.clamp_to_adapter_max = true;
        opts.stop_on_short_read = true;
        let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
        assert_eq!(out.bytes, b"abcde");
        assert_eq!(storage.seen_calls, vec![(0, 3), (3, 3)]);

        let mut zero_storage = ScriptedStorage::new(0);
        let err = read_bounded_object(&mut zero_storage, &test_path(), opts).unwrap_err();
        assert_eq!(err, BoundedReadError::ZeroReadBound);

        let mut zero_chunk_storage = ScriptedStorage::new(8);
        let err = read_bounded_object(
            &mut zero_chunk_storage,
            &test_path(),
            BoundedReadOptions::new(0, Some(10)),
        )
        .unwrap_err();
        assert_eq!(err, BoundedReadError::ZeroReadBound);
    }

    #[test]
    fn stop_at_limit_caps_reads_and_handles_zero_limit() {
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_bytes(b"abcd");
        storage.push_bytes(b"ef");
        storage.push_err(StorageFailure::Busy);

        let mut opts = BoundedReadOptions::new(4, Some(6));
        opts.stop_at_limit = true;
        let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
        assert_eq!(out.bytes, b"abcdef");
        assert_eq!(storage.seen_calls, vec![(0, 4), (4, 2)]);

        let mut empty_storage = ScriptedStorage::new(0);
        let mut zero_opts = BoundedReadOptions::new(4, Some(0));
        zero_opts.clamp_to_adapter_max = true;
        zero_opts.stop_at_limit = true;
        let out = read_bounded_object(&mut empty_storage, &test_path(), zero_opts).unwrap();
        assert!(out.bytes.is_empty());
        assert!(empty_storage.seen_calls.is_empty());
    }

    #[test]
    fn out_of_range_policies() {
        // Error policy propagates OutOfRange.
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_err(StorageFailure::OutOfRange);
        let opts = BoundedReadOptions::new(4, Some(10));
        assert_eq!(
            read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
            BoundedReadError::Storage(StorageFailure::OutOfRange)
        );

        // EofAfterStart errors at offset 0, succeeds after reading bytes.
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_err(StorageFailure::OutOfRange);
        let mut opts = BoundedReadOptions::new(4, Some(10));
        opts.out_of_range = OutOfRangePolicy::EofAfterStart;
        assert_eq!(
            read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
            BoundedReadError::Storage(StorageFailure::OutOfRange)
        );

        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_bytes(b"abcd");
        storage.push_err(StorageFailure::OutOfRange);
        let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
        assert_eq!(out.bytes, b"abcd");

        // EofAlways succeeds even at offset 0.
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_err(StorageFailure::OutOfRange);
        opts.out_of_range = OutOfRangePolicy::EofAlways;
        let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
        assert!(out.bytes.is_empty());
    }

    #[test]
    fn halve_on_bounds_exceeded_retries_and_returns_effective_chunk() {
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_step(|_offset, buf| {
            if buf.len() > 2 {
                Err(StorageFailure::BoundsExceeded)
            } else {
                buf[..2].copy_from_slice(b"ab");
                Ok(2)
            }
        });
        storage.push_step(|_offset, buf| {
            if buf.len() > 2 {
                Err(StorageFailure::BoundsExceeded)
            } else {
                buf[..2].copy_from_slice(b"ab");
                Ok(2)
            }
        });
        storage.push_bytes(b"ab");
        storage.push_bytes(b"c");
        storage.push_bytes(b"");

        let mut opts = BoundedReadOptions::new(8, Some(10));
        opts.halve_on_bounds_exceeded = true;
        let out = read_bounded_object(&mut storage, &test_path(), opts).unwrap();
        assert_eq!(out.bytes, b"abc");
        assert_eq!(out.effective_chunk_bytes, 2);
        assert_eq!(
            storage.seen_calls,
            vec![(0, 8), (0, 4), (0, 2), (2, 2), (3, 2)]
        );

        // Fails with Storage(BoundsExceeded) once chunk_size reaches 1.
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_err(StorageFailure::BoundsExceeded);
        storage.push_err(StorageFailure::BoundsExceeded);
        let mut opts = BoundedReadOptions::new(2, Some(10));
        opts.halve_on_bounds_exceeded = true;
        assert_eq!(
            read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
            BoundedReadError::Storage(StorageFailure::BoundsExceeded)
        );
    }

    #[test]
    fn distinguishes_not_found_at_start_and_mid_read() {
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_err(StorageFailure::NotFound);
        let opts = BoundedReadOptions::new(4, Some(10));
        assert_eq!(
            read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
            BoundedReadError::NotFoundAtStart
        );

        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_bytes(b"abcd");
        storage.push_err(StorageFailure::NotFound);
        assert_eq!(
            read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
            BoundedReadError::NotFoundMidRead
        );
    }

    #[test]
    fn detects_size_limit_offset_overflow_and_protocol_violation() {
        // SizeLimitExceeded
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_bytes(b"abcd");
        storage.push_bytes(b"ef");
        let opts = BoundedReadOptions::new(4, Some(5));
        assert_eq!(
            read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
            BoundedReadError::SizeLimitExceeded { bytes_read: 4 }
        );

        // OffsetOverflow
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_bytes(b"ab");
        let mut opts = BoundedReadOptions::new(4, None);
        opts.start_offset = u64::MAX - 1;
        assert_eq!(
            read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
            BoundedReadError::OffsetOverflow {
                offset: u64::MAX - 1,
            }
        );

        // ProtocolCountViolation
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_bytes(b"abcd");
        storage.push_step(|_offset, buf| Ok(buf.len() + 1));
        let opts = BoundedReadOptions::new(4, Some(16));
        assert_eq!(
            read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
            BoundedReadError::ProtocolCountViolation { bytes_read: 4 }
        );

        // Generic Storage failure
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_err(StorageFailure::Busy);
        assert_eq!(
            read_bounded_object(&mut storage, &test_path(), opts).unwrap_err(),
            BoundedReadError::Storage(StorageFailure::Busy)
        );
    }

    #[test]
    fn storage_path_starts_with_checks_segment_boundaries() {
        let root = StoragePath::root();
        let prefix = StoragePath::parse(b"unpublished/ledger").unwrap();
        let child = StoragePath::parse(b"unpublished/ledger/0000000000000000").unwrap();
        let nested = StoragePath::parse(b"unpublished/ledger/sub/item").unwrap();
        let sibling = StoragePath::parse(b"unpublished/ledger2/0000000000000000").unwrap();

        assert!(prefix.starts_with(&root));
        assert!(child.starts_with(&root));
        assert!(prefix.starts_with(&prefix));
        assert!(child.starts_with(&prefix));
        assert!(nested.starts_with(&prefix));
        assert!(!sibling.starts_with(&prefix));
        assert!(!root.starts_with(&prefix));
    }

    struct StubListStorage {
        response: Result<Option<Vec<StoragePath>>, StorageFailure>,
    }

    impl StorageFs for StubListStorage {
        fn read_at(
            &mut self,
            _path: &StoragePath,
            _offset: u64,
            _buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn create_exclusive(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            Ok(())
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Ok(PublishReceipt {
                generation: 1,
                fence: FenceToken::new(1),
            })
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }

        fn list_prefix(
            &mut self,
            _prefix: &StoragePath,
            _max_entries: usize,
        ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
            self.response.clone()
        }
    }

    #[test]
    fn list_prefix_default_returns_none_and_bounded_enforces_limits() {
        let prefix = StoragePath::parse(b"a/b").unwrap();
        let p0 = StoragePath::parse(b"a/b/0").unwrap();
        let p1 = StoragePath::parse(b"a/b/1").unwrap();

        // Default implementation returns Ok(None).
        let mut scripted = ScriptedStorage::new(usize::MAX);
        assert_eq!(scripted.list_prefix(&prefix, 8), Ok(None));

        // BoundedStorageFs enforces max_path_bytes on prefix.
        let tight_bounds = StorageBounds::new(64, 64, 2).unwrap();
        let mut bounded = BoundedStorageFs::new(
            StubListStorage {
                response: Ok(Some(vec![p0.clone()])),
            },
            tight_bounds,
        );
        assert_eq!(
            bounded.list_prefix(&prefix, 8),
            Err(StorageFailure::BoundsExceeded)
        );
        // Root prefix has encoded_len 0 and is allowed.
        assert_eq!(
            bounded.list_prefix(&StoragePath::root(), 1),
            Ok(Some(vec![p0.clone()]))
        );

        // BoundedStorageFs rejects inner returning more than max_entries as ProtocolViolation.
        let mut violating = BoundedStorageFs::new(
            StubListStorage {
                response: Ok(Some(vec![p0.clone(), p1.clone()])),
            },
            StorageBounds::interface_default(),
        );
        assert_eq!(
            violating.list_prefix(&prefix, 1),
            Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation
            )))
        );

        // &mut T blanket impl forwards list_prefix.
        let mut inner = StubListStorage {
            response: Ok(Some(vec![p0, p1])),
        };
        let mut_ref: &mut StubListStorage = &mut inner;
        let listed = StorageFs::list_prefix(&mut &mut *mut_ref, &prefix, 2).unwrap();
        assert_eq!(listed.as_ref().map(Vec::len), Some(2));
    }

    #[test]
    fn read_bounded_object_with_scratch_reuses_buffer_across_reads() {
        let mut storage = ScriptedStorage::new(usize::MAX);
        storage.push_bytes(b"hello");
        storage.push_bytes(b"world!");

        let mut opts = BoundedReadOptions::new(16, Some(64));
        opts.stop_on_short_read = true;

        let mut scratch = Vec::new();
        let first =
            read_bounded_object_with_scratch(&mut storage, &test_path(), opts, &mut scratch)
                .unwrap();
        assert_eq!(first.bytes, b"hello");
        let ptr_after_first = scratch.as_ptr();
        let cap_after_first = scratch.capacity();
        assert_eq!(scratch.len(), 16);

        let second =
            read_bounded_object_with_scratch(&mut storage, &test_path(), opts, &mut scratch)
                .unwrap();
        assert_eq!(second.bytes, b"world!");
        assert_eq!(scratch.as_ptr(), ptr_after_first);
        assert_eq!(scratch.capacity(), cap_after_first);
    }

    struct StubBatchStorage {
        create_results: std::collections::VecDeque<Result<(), StorageFailure>>,
        batch_override: Option<Result<Vec<CreateExclusiveOutcome>, StorageFailure>>,
        batch_calls: usize,
        single_calls: usize,
    }

    impl StorageFs for StubBatchStorage {
        fn read_at(
            &mut self,
            _path: &StoragePath,
            _offset: u64,
            _buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn stat(&mut self, _path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
            Err(StorageFailure::NotFound)
        }

        fn create_exclusive(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            self.single_calls += 1;
            self.create_results.pop_front().unwrap_or(Ok(()))
        }

        fn create_exclusive_batch(
            &mut self,
            items: &[(&StoragePath, &[u8])],
        ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
            self.batch_calls += 1;
            if let Some(override_result) = &self.batch_override {
                return override_result.clone();
            }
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

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Ok(PublishReceipt {
                generation: 1,
                fence: FenceToken::new(1),
            })
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    #[test]
    fn create_exclusive_batch_default_bounded_and_mut_ref_forwarding() {
        use std::collections::VecDeque;

        let p0 = StoragePath::parse(b"a/0").unwrap();
        let p1 = StoragePath::parse(b"a/1").unwrap();
        let p2 = StoragePath::parse(b"a/2").unwrap();

        // Default loop fallback on StubListStorage (does not override create_exclusive_batch).
        let mut default_storage = StubListStorage { response: Ok(None) };
        let items: Vec<(&StoragePath, &[u8])> = vec![(&p0, b"one"), (&p1, b"two")];
        assert_eq!(
            default_storage.create_exclusive_batch(&items),
            Ok(vec![
                CreateExclusiveOutcome::Created,
                CreateExclusiveOutcome::Created
            ])
        );
        assert_eq!(default_storage.create_exclusive_batch(&[]), Ok(Vec::new()));

        // Preserves AlreadyExists per-item and propagates non-AlreadyExists errors.
        let mut mixed = StubBatchStorage {
            create_results: VecDeque::from([Ok(()), Err(StorageFailure::AlreadyExists), Ok(())]),
            batch_override: None,
            batch_calls: 0,
            single_calls: 0,
        };
        let three: Vec<(&StoragePath, &[u8])> = vec![(&p0, b"a"), (&p1, b"b"), (&p2, b"c")];
        assert_eq!(
            mixed.create_exclusive_batch(&three),
            Ok(vec![
                CreateExclusiveOutcome::Created,
                CreateExclusiveOutcome::AlreadyExists,
                CreateExclusiveOutcome::Created,
            ])
        );
        mixed.create_results = VecDeque::from([Ok(()), Err(StorageFailure::Timeout)]);
        assert_eq!(
            mixed.create_exclusive_batch(&items),
            Err(StorageFailure::Timeout)
        );

        // BoundedStorageFs validates every path and object before dispatching to inner.
        let tight = StorageBounds::new(64, 4, 3).unwrap();
        let mut bounded = BoundedStorageFs::new(
            StubBatchStorage {
                create_results: VecDeque::new(),
                batch_override: None,
                batch_calls: 0,
                single_calls: 0,
            },
            tight,
        );
        let root = StoragePath::root();
        let long_path = StoragePath::parse(b"a/01").unwrap();
        assert_eq!(
            bounded.create_exclusive_batch(&[(&p0, b"ok"), (&root, b"ok")]),
            Err(StorageFailure::InvalidPath)
        );
        assert_eq!(
            bounded.create_exclusive_batch(&[(&p0, b"ok"), (&long_path, b"ok")]),
            Err(StorageFailure::BoundsExceeded)
        );
        assert_eq!(
            bounded.create_exclusive_batch(&[(&p0, b"ok"), (&p1, b"12345")]),
            Err(StorageFailure::BoundsExceeded)
        );
        assert_eq!(
            bounded.inner().batch_calls,
            0,
            "inner must not be called when any batch item violates bounds"
        );

        // BoundedStorageFs rejects inner returning mismatched outcome length.
        let mut violating = BoundedStorageFs::new(
            StubBatchStorage {
                create_results: VecDeque::new(),
                batch_override: Some(Ok(vec![CreateExclusiveOutcome::Created])),
                batch_calls: 0,
                single_calls: 0,
            },
            StorageBounds::interface_default(),
        );
        assert_eq!(
            violating.create_exclusive_batch(&items),
            Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation
            )))
        );

        // &mut T forwards create_exclusive_batch directly to the underlying impl.
        let mut inner = StubBatchStorage {
            create_results: VecDeque::new(),
            batch_override: Some(Ok(vec![
                CreateExclusiveOutcome::Created,
                CreateExclusiveOutcome::AlreadyExists,
            ])),
            batch_calls: 0,
            single_calls: 0,
        };
        let mut mut_ref: &mut StubBatchStorage = &mut inner;
        assert_eq!(
            StorageFs::create_exclusive_batch(&mut mut_ref, &items),
            Ok(vec![
                CreateExclusiveOutcome::Created,
                CreateExclusiveOutcome::AlreadyExists
            ])
        );
        assert_eq!(inner.batch_calls, 1);
        assert_eq!(inner.single_calls, 0);
    }
}
