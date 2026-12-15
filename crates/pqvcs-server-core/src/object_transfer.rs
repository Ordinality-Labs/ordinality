//! Bounded object transfer for scoped server objects (task 4.9).
//!
//! This module is the sans-I/O admission core between an authenticated object
//! route and the storage adapter. A caller must first complete the task-4.36
//! concealment ACL and present the resulting single-use [`ScopePermit`]. The
//! permit is a type-level witness that principal, domain, repository, policy
//! epoch and target were authorized before this module performs any existence,
//! metadata, byte or staging probe. Unauthorized requests never reach storage:
//! they fail in ACL evaluation and no transfer object is constructed.
//!
//! Uploads and downloads carry an exact announced length and content digest.
//! The strictest configured object ceiling is checked before memory is
//! reserved or storage is touched; streamed bytes are counted as they arrive;
//! and excess input is refused at the first byte beyond the announcement. A
//! final length or digest mismatch is never publication. Upload publication
//! follows the durable-CAS pattern: stage under a nonce-derived path, publish
//! no-replace, re-read the winner, byte-compare it, verify its digest, and
//! synchronize the containing directory before returning a reference.
//!
//! Tree expansion and transfer concurrency have independent deterministic
//! budgets. Tree references count each expansion occurrence (including repeated
//! references), reject active-stack cycles, and bound visited entries, expanded
//! path bytes and components. Transfer slots bound concurrent operations and
//! their announced resident bytes. A budget refusal is exact and is never
//! reported as verified content or corruption.

use std::collections::BTreeMap;
use std::fmt;

use crate::cas::{CasNonce, ObjectHasher};
use crate::concealment_acl::ScopePermit;
use crate::error::{ErrorClass, StorageFailure};
use crate::id::Digest48;
use crate::metadata_admission::valid_path;
use crate::quota::MAX_ENCODED_OBJECT_BYTES;
use crate::rec_codec::TypedId;
use crate::storage::{PublishMode, StorageFs, StoragePath};

/// Hard ceiling for one announced or actual transferred object (256 MiB).
pub const MAX_TRANSFER_OBJECT_BYTES: u64 = MAX_ENCODED_OBJECT_BYTES;
/// Hard ceiling for transfer control metadata represented outside content.
pub const MAX_TRANSFER_CONTROL_BYTES: usize = 1_048_576;
/// Requirement-2.7 shared tree-expansion entry ceiling.
pub const MAX_TREE_VISITED_ENTRIES: u64 = 1_000_000;
/// Requirement-2.7 shared expanded tree path-byte ceiling (128 MiB).
pub const MAX_TREE_EXPANDED_PATH_BYTES: u64 = 134_217_728;
/// Requirement-2.7 refusal threshold for components in one nonempty directory prefix.
pub const MAX_TREE_PATH_COMPONENTS: usize = 256;
/// Default streaming chunk size.
pub const DEFAULT_TRANSFER_CHUNK_BYTES: usize = 65_536;
/// Default maximum concurrent object transfers.
pub const DEFAULT_MAX_CONCURRENT_TRANSFERS: usize = 4;
/// Default global transfer memory reservation: one maximum object plus one chunk.
pub const DEFAULT_MAX_TRANSFER_MEMORY_BYTES: u64 = 268_500_992;
/// Capability bit permitting upload staging/publication.
pub const TRANSFER_CAPABILITY_UPLOAD: u64 = 1;
/// Capability bit permitting object lookup/download.
pub const TRANSFER_CAPABILITY_DOWNLOAD: u64 = 2;
/// Capability bit permitting tree-closure expansion.
pub const TRANSFER_CAPABILITY_TREE_CLOSURE: u64 = 4;
/// All currently defined transfer capabilities.
pub const TRANSFER_CAPABILITY_ALL: u64 = 7;
/// Hash algorithm component of the immutable CAS object namespace.
pub const TRANSFER_OBJECT_ALGORITHM: &[u8] = b"sha384";

fn hex_nibble(value: u8) -> u8 {
    match value {
        0 => b'0',
        1 => b'1',
        2 => b'2',
        3 => b'3',
        4 => b'4',
        5 => b'5',
        6 => b'6',
        7 => b'7',
        8 => b'8',
        9 => b'9',
        10 => b'a',
        11 => b'b',
        12 => b'c',
        13 => b'd',
        14 => b'e',
        _ => b'f',
    }
}

/// Canonical repository-relative object target `<alg>/<2-hex>/<digest>`.
///
/// The concealment ACL prepends `objects/` when it binds this target to a
/// backend storage path, producing the immutable CAS layout in the M4 storage
/// boundary. The digest width is fixed at 48 bytes by [`Digest48`], so this
/// edition's transfer namespace is pinned to `sha384`.
pub fn object_target_path(digest: Digest48) -> Vec<u8> {
    let first = digest.as_bytes().first().copied().unwrap_or(0);
    let hex = digest.hex();
    let mut out = Vec::with_capacity(106);
    out.extend_from_slice(TRANSFER_OBJECT_ALGORITHM);
    out.push(b'/');
    out.push(hex_nibble(first >> 4));
    out.push(hex_nibble(first & 0x0f));
    out.push(b'/');
    out.extend_from_slice(hex.as_bytes());
    out
}

fn checked_add_u64(left: u64, right: u64) -> Option<u64> {
    left.checked_add(right)
}

fn usize_to_u64(value: usize) -> Option<u64> {
    u64::try_from(value).ok()
}

fn u64_to_usize(value: u64) -> Option<usize> {
    usize::try_from(value).ok()
}

fn position_u64(value: u64) -> usize {
    u64_to_usize(value).unwrap_or(usize::MAX)
}

fn add_usize(left: usize, right: usize) -> Option<usize> {
    left.checked_add(right)
}

/// A transfer-capability axis whose absence must refuse before staging or probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransferCapability {
    /// Upload staging/publication.
    Upload,
    /// Object lookup/download.
    Download,
    /// Tree-closure expansion.
    TreeClosure,
}

impl TransferCapability {
    /// Capability bit corresponding to this axis.
    pub const fn bit(self) -> u64 {
        match self {
            Self::Upload => TRANSFER_CAPABILITY_UPLOAD,
            Self::Download => TRANSFER_CAPABILITY_DOWNLOAD,
            Self::TreeClosure => TRANSFER_CAPABILITY_TREE_CLOSURE,
        }
    }

    /// Stable machine-readable capability name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
            Self::TreeClosure => "tree-closure",
        }
    }
}

/// Resource dimension of a deterministic transfer budget refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransferResourceDimension {
    /// Announced or actual object bytes.
    ObjectBytes,
    /// Bounded control metadata bytes.
    ControlBytes,
    /// Concurrent transfer count.
    Concurrency,
    /// Global resident-byte reservation.
    Memory,
    /// Tree closure visited-entry count.
    TreeEntries,
    /// Tree closure expanded path bytes.
    TreePathBytes,
    /// Tree closure path component/depth count.
    TreeComponents,
    /// Checked accounting arithmetic overflowed.
    Arithmetic,
}

impl TransferResourceDimension {
    /// Stable machine-readable dimension name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ObjectBytes => "object-bytes",
            Self::ControlBytes => "control-bytes",
            Self::Concurrency => "concurrency",
            Self::Memory => "memory",
            Self::TreeEntries => "tree-entries",
            Self::TreePathBytes => "tree-path-bytes",
            Self::TreeComponents => "tree-components",
            Self::Arithmetic => "arithmetic",
        }
    }
}

/// Failure of the caller-supplied byte stream or byte sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransferStreamError {
    /// The adapter cannot currently supply or accept bytes.
    Unavailable,
    /// The adapter violated the stream contract.
    Malformed,
    /// The operation was cancelled by the adapter owner.
    Cancelled,
}

impl TransferStreamError {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "ERR_TRANSFER_STREAM_UNAVAILABLE",
            Self::Malformed => "ERR_TRANSFER_STREAM_MALFORMED",
            Self::Cancelled => "ERR_TRANSFER_STREAM_CANCELLED",
        }
    }
}

/// Exact object-transfer refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectTransferError {
    /// Transfer control input is malformed; position is exact where byte-backed.
    MalformedInput {
        /// Stable field or predicate name.
        field: &'static str,
        /// Exact byte position when meaningful.
        position: usize,
    },
    /// A required capability is inactive. No staging or lookup occurs.
    UnsupportedCapability {
        /// Missing capability.
        capability: TransferCapability,
    },
    /// A deterministic budget was exceeded. This is not content corruption.
    ResourceLimit {
        /// First exhausted dimension.
        dimension: TransferResourceDimension,
        /// Exact byte/entry position when meaningful.
        position: usize,
    },
    /// Actual streamed or stored bytes differ from the announcement.
    SizeMismatch {
        /// Announced byte count.
        announced: u64,
        /// Actual byte count known at refusal.
        actual: u64,
    },
    /// Actual bytes do not hash to the announced digest.
    DigestMismatch,
    /// Target mismatch, absence or forbidden access is uniformly concealed.
    Concealed,
    /// A nonce-derived staging path is occupied by different bytes.
    StagingConflict,
    /// The no-replace winner differs from the bytes being published.
    CorruptWinner,
    /// A tree expansion encountered an object already active on its stack.
    TreeCycle,
    /// Caller-supplied byte stream or sink failed.
    Stream(TransferStreamError),
    /// Storage backend failed after authorization.
    Storage(StorageFailure),
    /// Internal checked-state invariant failed.
    Internal,
}

impl ObjectTransferError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput { .. } => "ERR_TRANSFER_MALFORMED_INPUT",
            Self::UnsupportedCapability { .. } => "ERR_CAPABILITY_DISABLED",
            Self::ResourceLimit { .. } => "ERR_RESOURCE_LIMIT",
            Self::SizeMismatch { .. } => "ERR_TRANSFER_SIZE_MISMATCH",
            Self::DigestMismatch => "ERR_TRANSFER_DIGEST_MISMATCH",
            Self::Concealed => "ERR_CONCEALMENT_ACL_CONCEALED",
            Self::StagingConflict => "ERR_TRANSFER_STAGING_CONFLICT",
            Self::CorruptWinner => "ERR_TRANSFER_CORRUPT_WINNER",
            Self::TreeCycle => "ERR_TRANSFER_TREE_CYCLE",
            Self::Stream(error) => error.code(),
            Self::Storage(failure) => failure.code(),
            Self::Internal => "ERR_INTERNAL",
        }
    }

    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::MalformedInput { .. }
            | Self::SizeMismatch { .. }
            | Self::DigestMismatch
            | Self::TreeCycle => ErrorClass::InvalidInput,
            Self::UnsupportedCapability { .. } | Self::Concealed => ErrorClass::Authorization,
            Self::ResourceLimit { .. } => ErrorClass::ResourceExhausted,
            Self::StagingConflict => ErrorClass::Conflict,
            Self::CorruptWinner => ErrorClass::Storage,
            Self::Stream(TransferStreamError::Cancelled) => ErrorClass::Cancelled,
            Self::Stream(_) => ErrorClass::Backend,
            Self::Storage(_) => ErrorClass::Storage,
            Self::Internal => ErrorClass::Internal,
        }
    }

    /// Adapter HTTP status mapping for this boundary.
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::MalformedInput { .. } => 400,
            Self::UnsupportedCapability { .. } | Self::Concealed => 403,
            Self::ResourceLimit {
                dimension:
                    TransferResourceDimension::Concurrency | TransferResourceDimension::Memory,
                ..
            } => 429,
            Self::ResourceLimit { .. } => 413,
            Self::SizeMismatch { .. } | Self::DigestMismatch | Self::TreeCycle => 422,
            Self::StagingConflict | Self::CorruptWinner => 409,
            Self::Stream(_) | Self::Storage(_) => 503,
            Self::Internal => 500,
        }
    }

    fn malformed(field: &'static str, position: usize) -> Self {
        Self::MalformedInput { field, position }
    }

    fn resource(dimension: TransferResourceDimension, position: usize) -> Self {
        Self::ResourceLimit {
            dimension,
            position,
        }
    }
}

impl fmt::Display for ObjectTransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ObjectTransferError {}

/// Bounded object-transfer limits. Values are copied at construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferLimits {
    /// Maximum announced or actual object bytes; must not exceed 256 MiB.
    pub max_object_bytes: u64,
    /// Maximum control metadata bytes for one transfer request.
    pub max_control_bytes: usize,
    /// Stream read/write chunk size.
    pub read_chunk_bytes: usize,
    /// Shared tree visited-entry ceiling.
    pub max_tree_entries: u64,
    /// Shared tree expanded-path-byte ceiling.
    pub max_tree_path_bytes: u64,
    /// Maximum components in one expanded directory prefix.
    pub max_tree_components: usize,
    /// Concurrent transfer ceiling.
    pub max_concurrent_transfers: usize,
    /// Global announced resident-byte ceiling outside the stream decoder.
    pub max_memory_bytes: u64,
}

impl TransferLimits {
    /// Deterministic interface defaults implementing the requirement ceilings.
    pub const fn interface_default() -> Self {
        Self {
            max_object_bytes: MAX_TRANSFER_OBJECT_BYTES,
            max_control_bytes: MAX_TRANSFER_CONTROL_BYTES,
            read_chunk_bytes: DEFAULT_TRANSFER_CHUNK_BYTES,
            max_tree_entries: MAX_TREE_VISITED_ENTRIES,
            max_tree_path_bytes: MAX_TREE_EXPANDED_PATH_BYTES,
            max_tree_components: MAX_TREE_PATH_COMPONENTS,
            max_concurrent_transfers: DEFAULT_MAX_CONCURRENT_TRANSFERS,
            max_memory_bytes: DEFAULT_MAX_TRANSFER_MEMORY_BYTES,
        }
    }

    /// Validates the configured limits against hard interface ceilings.
    pub fn validated(self) -> Result<Self, ObjectTransferError> {
        if self.max_object_bytes == 0 || self.max_object_bytes > MAX_TRANSFER_OBJECT_BYTES {
            return Err(ObjectTransferError::malformed("max_object_bytes", 0));
        }
        if self.max_control_bytes == 0 || self.max_control_bytes > MAX_TRANSFER_CONTROL_BYTES {
            return Err(ObjectTransferError::malformed("max_control_bytes", 0));
        }
        if self.read_chunk_bytes == 0
            || usize_to_u64(self.read_chunk_bytes).is_none_or(|chunk| chunk > self.max_object_bytes)
        {
            return Err(ObjectTransferError::malformed("read_chunk_bytes", 0));
        }
        if self.max_tree_entries == 0 || self.max_tree_entries > MAX_TREE_VISITED_ENTRIES {
            return Err(ObjectTransferError::malformed("max_tree_entries", 0));
        }
        if self.max_tree_path_bytes == 0 || self.max_tree_path_bytes > MAX_TREE_EXPANDED_PATH_BYTES
        {
            return Err(ObjectTransferError::malformed("max_tree_path_bytes", 0));
        }
        if self.max_tree_components == 0 || self.max_tree_components > MAX_TREE_PATH_COMPONENTS {
            return Err(ObjectTransferError::malformed("max_tree_components", 0));
        }
        if self.max_concurrent_transfers == 0 || self.max_memory_bytes == 0 {
            return Err(ObjectTransferError::malformed("concurrency_or_memory", 0));
        }
        Ok(self)
    }
}

/// Sixteen-byte transfer identifier used for staging and concurrency idempotence.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransferId([u8; 16]);

impl TransferId {
    /// Wraps exactly sixteen bytes.
    pub const fn from_array(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Deterministic test/adapter constructor; uniqueness is caller policy.
    pub const fn from_u64(value: u64) -> Self {
        let nonce = CasNonce::from_u64(value);
        Self(*nonce.as_bytes())
    }

    /// Borrows identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hexadecimal representation.
    pub fn hex(self) -> String {
        let mut out = String::with_capacity(32);
        for byte in self.0 {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl fmt::Debug for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

/// Exact announced object content and digest for one transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectTransferRequest {
    /// Idempotent transfer identifier.
    pub id: TransferId,
    /// Canonical CAS object target `<alg>/<2-hex>/<digest>` authorized by the permit.
    pub target_path: Vec<u8>,
    /// Exact announced content bytes.
    pub announced_len: u64,
    /// Digest the actual content must hash to.
    pub expected_digest: Digest48,
}

/// Proof of one active concurrency/memory reservation.
///
/// The token is consumed by [`ObjectTransfer::release_transfer`]. Adapters with
/// an asynchronous lifecycle may reserve before dispatch and release after the
/// terminal outcome; synchronous upload/download methods manage this token
/// internally and release it on every success or refusal path.
#[derive(Debug, PartialEq, Eq)]
pub struct TransferReservation {
    id: TransferId,
    memory_bytes: u64,
}

impl TransferReservation {
    /// Reserved transfer identifier.
    pub const fn id(&self) -> TransferId {
        self.id
    }

    /// Bytes charged to the global memory budget.
    pub const fn memory_bytes(&self) -> u64 {
        self.memory_bytes
    }
}

/// Result of an authorized verified transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectTransferReceipt {
    /// Transfer identifier.
    pub id: TransferId,
    /// Canonical repository-relative target.
    pub target_path: Vec<u8>,
    /// Exact storage path in the scoped backend.
    pub storage_path: StoragePath,
    /// Verified digest.
    pub digest: Digest48,
    /// Verified byte count.
    pub len: u64,
    /// Whether publication reused an identical existing object.
    pub deduplicated: bool,
    /// Number of stream chunks written or delivered after verification.
    pub chunks: u64,
}

/// Caller-supplied bounded byte stream. Return zero only at end of stream.
pub trait TransferByteStream {
    /// Fills up to `buf.len()` bytes and returns the number produced.
    fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, TransferStreamError>;
}

/// Caller-supplied destination for verified download bytes.
pub trait TransferByteSink {
    /// Accepts one contiguous verified chunk.
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), TransferStreamError>;
}

/// Deterministic slice-backed stream useful for tests and offline adapters.
#[derive(Debug, Clone)]
pub struct SliceStream<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> SliceStream<'a> {
    /// Creates a stream over borrowed bytes.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    /// Bytes consumed so far.
    pub const fn offset(&self) -> usize {
        self.offset
    }
}

impl TransferByteStream for SliceStream<'_> {
    fn read_chunk(&mut self, buf: &mut [u8]) -> Result<usize, TransferStreamError> {
        let remaining = self.bytes.len().saturating_sub(self.offset);
        let count = remaining.min(buf.len());
        let end = self
            .offset
            .checked_add(count)
            .ok_or(TransferStreamError::Malformed)?;
        let Some(source) = self.bytes.get(self.offset..end) else {
            return Err(TransferStreamError::Malformed);
        };
        let Some(destination) = buf.get_mut(..count) else {
            return Err(TransferStreamError::Malformed);
        };
        destination.copy_from_slice(source);
        self.offset = end;
        Ok(count)
    }
}

/// Vec-backed sink useful for tests and offline adapters.
#[derive(Debug, Clone, Default)]
pub struct VecSink {
    bytes: Vec<u8>,
}

impl VecSink {
    /// Consumes the sink and returns collected bytes.
    pub fn into_inner(self) -> Vec<u8> {
        self.bytes
    }

    /// Borrows collected bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl TransferByteSink for VecSink {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), TransferStreamError> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
}

#[derive(Debug)]
struct ConcurrencyBudget {
    max_transfers: usize,
    max_memory_bytes: u64,
    active: BTreeMap<TransferId, u64>,
}

impl ConcurrencyBudget {
    fn new(max_transfers: usize, max_memory_bytes: u64) -> Self {
        Self {
            max_transfers,
            max_memory_bytes,
            active: BTreeMap::new(),
        }
    }

    fn acquire(&mut self, id: TransferId, memory_bytes: u64) -> Result<(), ObjectTransferError> {
        if self.active.contains_key(&id) {
            return Err(ObjectTransferError::malformed("transfer_id", 0));
        }
        if self.active.len() >= self.max_transfers {
            return Err(ObjectTransferError::resource(
                TransferResourceDimension::Concurrency,
                self.active.len(),
            ));
        }
        let current = self
            .active
            .values()
            .try_fold(0u64, |total, charge| checked_add_u64(total, *charge))
            .ok_or(ObjectTransferError::resource(
                TransferResourceDimension::Arithmetic,
                0,
            ))?;
        let next = checked_add_u64(current, memory_bytes).ok_or(ObjectTransferError::resource(
            TransferResourceDimension::Arithmetic,
            0,
        ))?;
        if next > self.max_memory_bytes {
            return Err(ObjectTransferError::resource(
                TransferResourceDimension::Memory,
                position_u64(next),
            ));
        }
        self.active.insert(id, memory_bytes);
        Ok(())
    }

    fn release(&mut self, id: TransferId) {
        self.active.remove(&id);
    }

    fn active_len(&self) -> usize {
        self.active.len()
    }

    fn memory_bytes(&self) -> u64 {
        self.active
            .values()
            .fold(0u64, |total, charge| total.saturating_add(*charge))
    }
}

/// Shared deterministic tree-expansion budget.
///
/// `enter` counts every expansion occurrence. There is deliberately no global
/// visited-set suppression: a repeated object is charged again whenever it is
/// expanded. Cycle detection applies only to the active expansion stack.
#[derive(Debug, Clone)]
pub struct TreeClosureBudget {
    limits: TransferLimits,
    visited_entries: u64,
    expanded_path_bytes: u64,
    active_stack: Vec<TypedId>,
}

impl TreeClosureBudget {
    /// Starts an empty budget after validating the hard interface ceilings.
    pub fn new(limits: TransferLimits) -> Result<Self, ObjectTransferError> {
        Ok(Self::from_validated(limits.validated()?))
    }

    fn from_validated(limits: TransferLimits) -> Self {
        Self {
            limits,
            visited_entries: 0,
            expanded_path_bytes: 0,
            active_stack: Vec::new(),
        }
    }

    /// Number of expansion occurrences charged.
    pub const fn visited_entries(&self) -> u64 {
        self.visited_entries
    }

    /// Expanded path bytes charged.
    pub const fn expanded_path_bytes(&self) -> u64 {
        self.expanded_path_bytes
    }

    /// Current active expansion depth.
    pub fn active_depth(&self) -> usize {
        self.active_stack.len()
    }

    /// Enters one exact object expansion at `path`.
    pub fn enter(&mut self, object: TypedId, path: &[u8]) -> Result<(), ObjectTransferError> {
        if !valid_tree_path(path) {
            let position = invalid_path_position(path);
            return Err(ObjectTransferError::malformed("tree_path", position));
        }
        if self.active_stack.contains(&object) {
            return Err(ObjectTransferError::TreeCycle);
        }
        let next_entries = checked_add_u64(self.visited_entries, 1).ok_or(
            ObjectTransferError::resource(TransferResourceDimension::Arithmetic, 0),
        )?;
        if next_entries > self.limits.max_tree_entries {
            return Err(ObjectTransferError::resource(
                TransferResourceDimension::TreeEntries,
                position_u64(self.visited_entries),
            ));
        }
        let path_len = usize_to_u64(path.len()).ok_or(ObjectTransferError::resource(
            TransferResourceDimension::Arithmetic,
            0,
        ))?;
        let next_path_bytes = checked_add_u64(self.expanded_path_bytes, path_len).ok_or(
            ObjectTransferError::resource(TransferResourceDimension::Arithmetic, 0),
        )?;
        if next_path_bytes > self.limits.max_tree_path_bytes {
            return Err(ObjectTransferError::resource(
                TransferResourceDimension::TreePathBytes,
                position_u64(self.expanded_path_bytes),
            ));
        }
        let components = path_components(path);
        let next_depth = self.active_stack.len().saturating_add(1);
        if (components != 0 && components >= self.limits.max_tree_components)
            || next_depth >= self.limits.max_tree_components
        {
            return Err(ObjectTransferError::resource(
                TransferResourceDimension::TreeComponents,
                path.len(),
            ));
        }
        self.visited_entries = next_entries;
        self.expanded_path_bytes = next_path_bytes;
        self.active_stack.push(object);
        Ok(())
    }

    /// Leaves the innermost expansion and requires the exact matching object.
    pub fn leave(&mut self, object: &TypedId) -> Result<(), ObjectTransferError> {
        match self.active_stack.pop() {
            Some(active) if active == *object => Ok(()),
            Some(active) => {
                self.active_stack.push(active);
                Err(ObjectTransferError::malformed("tree_expansion_order", 0))
            }
            None => Err(ObjectTransferError::malformed("tree_expansion_order", 0)),
        }
    }
}

fn valid_tree_path(path: &[u8]) -> bool {
    path.is_empty() || valid_path(path, false)
}

fn path_components(path: &[u8]) -> usize {
    if path.is_empty() {
        0
    } else {
        path.split(|byte| *byte == b'/').count()
    }
}

fn invalid_path_position(path: &[u8]) -> usize {
    if path.is_empty() {
        return 0;
    }
    for (position, byte) in path.iter().enumerate() {
        if matches!(byte, b'\\' | 0) || byte.is_ascii_control() {
            return position;
        }
    }
    path.len().saturating_sub(1)
}

fn validate_request(
    request: &ObjectTransferRequest,
    permit: &ScopePermit<'_>,
    limits: &TransferLimits,
) -> Result<StoragePath, ObjectTransferError> {
    if !valid_path(&request.target_path, false) {
        return Err(ObjectTransferError::malformed(
            "target_path",
            invalid_path_position(&request.target_path),
        ));
    }
    if request.announced_len > limits.max_object_bytes {
        return Err(ObjectTransferError::resource(
            TransferResourceDimension::ObjectBytes,
            position_u64(limits.max_object_bytes),
        ));
    }
    let fixed_control = 96usize;
    let control_bytes = add_usize(request.target_path.len(), fixed_control).ok_or(
        ObjectTransferError::resource(TransferResourceDimension::Arithmetic, 0),
    )?;
    if control_bytes > limits.max_control_bytes {
        return Err(ObjectTransferError::resource(
            TransferResourceDimension::ControlBytes,
            control_bytes,
        ));
    }
    if permit.target_path() != request.target_path.as_slice() {
        return Err(ObjectTransferError::Concealed);
    }
    if object_target_path(request.expected_digest) != request.target_path {
        return Err(ObjectTransferError::malformed("object_digest_binding", 0));
    }
    Ok(permit.storage_path().clone())
}

fn memory_charge(limits: &TransferLimits, announced_len: u64) -> Result<u64, ObjectTransferError> {
    let chunk = usize_to_u64(limits.read_chunk_bytes).ok_or(ObjectTransferError::resource(
        TransferResourceDimension::Arithmetic,
        0,
    ))?;
    checked_add_u64(announced_len, chunk).ok_or(ObjectTransferError::resource(
        TransferResourceDimension::Arithmetic,
        0,
    ))
}

fn staging_path(id: TransferId) -> Result<StoragePath, ObjectTransferError> {
    let text = format!("staging/{}", id.hex());
    StoragePath::parse(text.as_bytes()).map_err(|_| ObjectTransferError::Internal)
}

fn parent_path(path: &StoragePath) -> StoragePath {
    path.parent()
}

fn read_object_bounded<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    max_object_bytes: u64,
    read_chunk_bytes: usize,
) -> Result<Vec<u8>, ObjectTransferError> {
    let mut bytes = Vec::new();
    let mut offset = 0u64;
    let mut chunk = vec![0u8; read_chunk_bytes];
    loop {
        let count = storage
            .read_at(path, offset, &mut chunk)
            .map_err(ObjectTransferError::Storage)?;
        if count == 0 {
            break;
        }
        if count > chunk.len() {
            return Err(ObjectTransferError::Internal);
        }
        let count_u64 = usize_to_u64(count).ok_or(ObjectTransferError::resource(
            TransferResourceDimension::Arithmetic,
            position_u64(offset),
        ))?;
        let next = checked_add_u64(offset, count_u64).ok_or(ObjectTransferError::resource(
            TransferResourceDimension::Arithmetic,
            position_u64(offset),
        ))?;
        if next > max_object_bytes {
            return Err(ObjectTransferError::resource(
                TransferResourceDimension::ObjectBytes,
                position_u64(max_object_bytes),
            ));
        }
        let Some(part) = chunk.get(..count) else {
            return Err(ObjectTransferError::Internal);
        };
        bytes.extend_from_slice(part);
        offset = next;
    }
    Ok(bytes)
}

/// Bounded transfer manager over one scope-rooted storage adapter.
#[derive(Debug)]
pub struct ObjectTransfer<S, H> {
    storage: S,
    hasher: H,
    limits: TransferLimits,
    capabilities: u64,
    concurrency: ConcurrencyBudget,
}

impl<S, H> ObjectTransfer<S, H>
where
    S: StorageFs,
    H: ObjectHasher,
{
    /// Constructs a manager with explicit capabilities and validated limits.
    pub fn new(
        storage: S,
        hasher: H,
        limits: TransferLimits,
        capabilities: u64,
    ) -> Result<Self, ObjectTransferError> {
        let limits = limits.validated()?;
        if capabilities & !TRANSFER_CAPABILITY_ALL != 0 {
            return Err(ObjectTransferError::malformed("capabilities", 0));
        }
        Ok(Self {
            concurrency: ConcurrencyBudget::new(
                limits.max_concurrent_transfers,
                limits.max_memory_bytes,
            ),
            storage,
            hasher,
            limits,
            capabilities,
        })
    }

    /// Borrows the storage adapter.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows the storage adapter.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the manager and returns storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Configured validated limits.
    pub const fn limits(&self) -> TransferLimits {
        self.limits
    }

    /// Number of active transfer slots.
    pub fn active_transfers(&self) -> usize {
        self.concurrency.active_len()
    }

    /// Bytes currently reserved by active transfers.
    pub fn active_memory_bytes(&self) -> u64 {
        self.concurrency.memory_bytes()
    }

    /// Creates a tree-closure budget when that capability is enabled.
    pub fn tree_closure_budget(&self) -> Result<TreeClosureBudget, ObjectTransferError> {
        if self.capabilities & TRANSFER_CAPABILITY_TREE_CLOSURE == 0 {
            return Err(ObjectTransferError::UnsupportedCapability {
                capability: TransferCapability::TreeClosure,
            });
        }
        Ok(TreeClosureBudget::from_validated(self.limits))
    }

    fn require_capability(
        &self,
        capability: TransferCapability,
    ) -> Result<(), ObjectTransferError> {
        if self.capabilities & capability.bit() == 0 {
            Err(ObjectTransferError::UnsupportedCapability { capability })
        } else {
            Ok(())
        }
    }

    /// Reserves one concurrent transfer and its exact memory charge.
    ///
    /// This public boundary exists for adapters whose transfer lifecycle spans
    /// asynchronous effect completion. The returned token must be released
    /// exactly once through [`Self::release_transfer`]; leaking it conservatively
    /// keeps the slot charged rather than making quota disappear.
    pub fn reserve_transfer(
        &mut self,
        id: TransferId,
        memory_bytes: u64,
    ) -> Result<TransferReservation, ObjectTransferError> {
        self.concurrency.acquire(id, memory_bytes)?;
        Ok(TransferReservation { id, memory_bytes })
    }

    /// Releases one exact reservation token.
    pub fn release_transfer(&mut self, reservation: TransferReservation) {
        self.concurrency.release(reservation.id);
    }

    fn acquire(
        &mut self,
        request: &ObjectTransferRequest,
    ) -> Result<TransferReservation, ObjectTransferError> {
        let charge = memory_charge(&self.limits, request.announced_len)?;
        self.reserve_transfer(request.id, charge)
    }

    /// Streams, verifies and durably publishes one authorized object.
    ///
    /// Capability and announced-size checks occur before stream consumption,
    /// memory reservation or any storage dispatch. Digest mismatch also occurs
    /// before staging, so unverifiable input is never staged.
    pub fn upload<St: TransferByteStream>(
        &mut self,
        permit: ScopePermit<'_>,
        request: ObjectTransferRequest,
        stream: &mut St,
    ) -> Result<ObjectTransferReceipt, ObjectTransferError> {
        self.require_capability(TransferCapability::Upload)?;
        let storage_path = validate_request(&request, &permit, &self.limits)?;
        let reservation = self.acquire(&request)?;
        let outcome = self.upload_after_acquire(&storage_path, &request, stream);
        self.release_transfer(reservation);
        outcome
    }

    fn upload_after_acquire<St: TransferByteStream>(
        &mut self,
        storage_path: &StoragePath,
        request: &ObjectTransferRequest,
        stream: &mut St,
    ) -> Result<ObjectTransferReceipt, ObjectTransferError> {
        let (bytes, chunks) = read_announced_stream(stream, self.limits, request.announced_len)?;
        let digest = self.hasher.digest(&bytes);
        if digest != request.expected_digest {
            return Err(ObjectTransferError::DigestMismatch);
        }
        let staging = staging_path(request.id)?;
        self.stage_bytes(&staging, &bytes)?;
        let duplicated = match self
            .storage
            .publish(storage_path, &bytes, PublishMode::NoReplace)
        {
            Ok(_) => false,
            Err(StorageFailure::AlreadyExists) => true,
            Err(failure) => return Err(ObjectTransferError::Storage(failure)),
        };
        let winner = read_object_bounded(
            &mut self.storage,
            storage_path,
            self.limits.max_object_bytes,
            self.limits.read_chunk_bytes,
        )?;
        if winner != bytes {
            return Err(ObjectTransferError::CorruptWinner);
        }
        if self.hasher.digest(&winner) != request.expected_digest {
            return Err(ObjectTransferError::DigestMismatch);
        }
        self.storage
            .sync_dir(&parent_path(storage_path))
            .map_err(ObjectTransferError::Storage)?;
        Ok(ObjectTransferReceipt {
            id: request.id,
            target_path: request.target_path.clone(),
            storage_path: storage_path.clone(),
            digest,
            len: request.announced_len,
            deduplicated: duplicated,
            chunks,
        })
    }

    fn stage_bytes(
        &mut self,
        staging: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), ObjectTransferError> {
        match self.storage.create_exclusive(staging, bytes) {
            Ok(()) => Ok(()),
            Err(StorageFailure::AlreadyExists) => {
                let existing = read_object_bounded(
                    &mut self.storage,
                    staging,
                    self.limits.max_object_bytes,
                    self.limits.read_chunk_bytes,
                )?;
                if existing == bytes {
                    Ok(())
                } else {
                    Err(ObjectTransferError::StagingConflict)
                }
            }
            Err(failure) => Err(ObjectTransferError::Storage(failure)),
        }
    }

    /// Looks up, verifies and streams one authorized object only after verification.
    ///
    /// Storage absence and backend permission denial are concealed exactly as
    /// in the ACL probe boundary. Bytes are not delivered to `sink` until the
    /// complete object's length and digest have been verified.
    pub fn download<K: TransferByteSink>(
        &mut self,
        permit: ScopePermit<'_>,
        request: ObjectTransferRequest,
        sink: &mut K,
    ) -> Result<ObjectTransferReceipt, ObjectTransferError> {
        self.require_capability(TransferCapability::Download)?;
        let storage_path = validate_request(&request, &permit, &self.limits)?;
        let reservation = self.acquire(&request)?;
        let outcome = self.download_after_acquire(&storage_path, &request, sink);
        self.release_transfer(reservation);
        outcome
    }

    fn download_after_acquire<K: TransferByteSink>(
        &mut self,
        storage_path: &StoragePath,
        request: &ObjectTransferRequest,
        sink: &mut K,
    ) -> Result<ObjectTransferReceipt, ObjectTransferError> {
        let bytes = match read_object_bounded(
            &mut self.storage,
            storage_path,
            request.announced_len,
            self.limits.read_chunk_bytes,
        ) {
            Ok(bytes) => bytes,
            Err(ObjectTransferError::Storage(
                StorageFailure::NotFound | StorageFailure::PermissionDenied,
            )) => return Err(ObjectTransferError::Concealed),
            Err(error) => return Err(error),
        };
        let actual_len = usize_to_u64(bytes.len()).ok_or(ObjectTransferError::resource(
            TransferResourceDimension::Arithmetic,
            0,
        ))?;
        if actual_len != request.announced_len {
            return Err(ObjectTransferError::SizeMismatch {
                announced: request.announced_len,
                actual: actual_len,
            });
        }
        let digest = self.hasher.digest(&bytes);
        if digest != request.expected_digest {
            return Err(ObjectTransferError::CorruptWinner);
        }
        let mut chunks = 0u64;
        for chunk in bytes.chunks(self.limits.read_chunk_bytes) {
            sink.write_chunk(chunk)
                .map_err(ObjectTransferError::Stream)?;
            chunks = checked_add_u64(chunks, 1).ok_or(ObjectTransferError::resource(
                TransferResourceDimension::Arithmetic,
                0,
            ))?;
        }
        Ok(ObjectTransferReceipt {
            id: request.id,
            target_path: request.target_path.clone(),
            storage_path: storage_path.clone(),
            digest,
            len: actual_len,
            deduplicated: true,
            chunks,
        })
    }
}

fn read_announced_stream<St: TransferByteStream>(
    stream: &mut St,
    limits: TransferLimits,
    announced_len: u64,
) -> Result<(Vec<u8>, u64), ObjectTransferError> {
    let mut bytes = Vec::new();
    let mut chunk = vec![0u8; limits.read_chunk_bytes];
    let mut actual = 0u64;
    let mut chunks = 0u64;
    loop {
        let count = stream
            .read_chunk(&mut chunk)
            .map_err(ObjectTransferError::Stream)?;
        if count == 0 {
            break;
        }
        if count > chunk.len() {
            return Err(ObjectTransferError::Stream(TransferStreamError::Malformed));
        }
        let count_u64 = usize_to_u64(count).ok_or(ObjectTransferError::resource(
            TransferResourceDimension::Arithmetic,
            position_u64(actual),
        ))?;
        let next = checked_add_u64(actual, count_u64).ok_or(ObjectTransferError::resource(
            TransferResourceDimension::Arithmetic,
            position_u64(actual),
        ))?;
        if next > limits.max_object_bytes || next > announced_len {
            let first_excess = limits.max_object_bytes.min(announced_len);
            return Err(ObjectTransferError::resource(
                TransferResourceDimension::ObjectBytes,
                position_u64(first_excess),
            ));
        }
        let Some(part) = chunk.get(..count) else {
            return Err(ObjectTransferError::Stream(TransferStreamError::Malformed));
        };
        bytes.extend_from_slice(part);
        actual = next;
        chunks = checked_add_u64(chunks, 1).ok_or(ObjectTransferError::resource(
            TransferResourceDimension::Arithmetic,
            position_u64(actual),
        ))?;
    }
    if actual != announced_len {
        return Err(ObjectTransferError::SizeMismatch {
            announced: announced_len,
            actual,
        });
    }
    Ok((bytes, chunks))
}
