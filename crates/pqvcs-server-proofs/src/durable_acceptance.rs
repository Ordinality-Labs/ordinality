//! Durable acceptance capture for proof-carrying changes.
//!
//! This module is the storage owner for the M5 durability lane. It writes the
//! operation's immutable payload objects, stages the canonical acceptance
//! record, synchronizes and rereads those bytes, and then performs exactly one
//! compare-and-publish mutation of the acceptance head. A losing writer never
//! replaces the winner: generation/fence mismatches are reported as
//! stale-writer outcomes. An exact retry recognizes the already published
//! acceptance record and completes only the missing idempotent durability
//! checks before returning the original receipt facts.
//!
//! The implementation is intentionally against [`StorageFs`], not a host
//! filesystem. The compare-and-publish generation and fence are the storage
//! owner's receipt; `sync_dir` is the only directory-durability primitive
//! exposed by that contract. Because the seam has no separate file-data sync
//! call, `data_sync` means every required payload/staged byte object was
//! completely written, its owning directory synchronized, and its exact bytes
//! independently reread before the acceptance-head publication.

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::change_proof::{
    durability_digest, durability_record, DurabilityRecordFields, PccDurabilityFacts,
    PccDurabilityOutcome, PccRefusal, ProofRecord, PCC_MAX_OBJECTS,
};
use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_n, put_u64, Reader, RecordError, RecordErrorKind, MAX_RECORD_BYTES,
};
use pqvcs_server_foundation::storage::{
    CreateExclusiveOutcome, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata,
    StoragePath, DEFAULT_MAX_OBJECT_BYTES,
};

/// Canonical acceptance-record tag, including the terminating NUL.
#[doc(hidden)]
pub const DURABLE_ACCEPTANCE_TAG: &[u8] = b"pqvcs/durable-acceptance/v1\0";
/// Append-receipt status emitted after the complete durability sequence.
#[doc(hidden)]
pub const DURABLE_ACCEPTANCE_STATUS_DURABLE: &[u8] = b"durable";
/// Maximum encoded acceptance-record size. This is deliberately the M4 record
/// codec bound rather than the much larger PCC envelope budget.
#[doc(hidden)]
pub const MAX_DURABLE_ACCEPTANCE_BYTES: usize = MAX_RECORD_BYTES;

/// Storage layout used by the durable-acceptance owner.
///
/// Objects and staged records are content-addressed below their respective
/// prefixes. The acceptance head is the only mutable publication point. The
/// prefixes must be non-root and mutually disjoint, and the head must not be
/// below either prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct DurableAcceptancePaths {
    /// Prefix containing immutable payload objects named by their SHA-384 object ID.
    pub objects_prefix: StoragePath,
    /// Prefix containing immutable staged acceptance records named by operation ID.
    pub staged_prefix: StoragePath,
    /// Mutable compare-and-published acceptance head.
    pub acceptance_head: StoragePath,
}

impl DurableAcceptancePaths {
    /// Validates a storage layout.
    #[doc(hidden)]
    pub fn new(
        objects_prefix: StoragePath,
        staged_prefix: StoragePath,
        acceptance_head: StoragePath,
    ) -> Result<Self, DurableAcceptanceError> {
        if objects_prefix.is_root() || staged_prefix.is_root() || acceptance_head.is_root() {
            return Err(DurableAcceptanceError::InvalidInput("root paths"));
        }
        if paths_overlap(&objects_prefix, &staged_prefix)
            || paths_overlap(&objects_prefix, &acceptance_head)
            || paths_overlap(&staged_prefix, &acceptance_head)
        {
            return Err(DurableAcceptanceError::InvalidInput("overlapping paths"));
        }
        Ok(Self {
            objects_prefix,
            staged_prefix,
            acceptance_head,
        })
    }

    /// Content-addressed path for one payload object ID.
    #[doc(hidden)]
    pub fn object_path(&self, object_id: &[u8; 48]) -> Result<StoragePath, DurableAcceptanceError> {
        content_path(&self.objects_prefix, object_id)
    }

    /// Content-addressed staged path for one operation ID.
    #[doc(hidden)]
    pub fn staged_path(
        &self,
        operation_id: &[u8; 48],
    ) -> Result<StoragePath, DurableAcceptanceError> {
        content_path(&self.staged_prefix, operation_id)
    }
}

/// Local bounds applied before storage-backend bounds are consulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct DurableAcceptanceBudget {
    /// Maximum bytes in one payload object.
    pub max_object_bytes: usize,
    /// Maximum bytes in the canonical operation payload.
    pub max_operation_bytes: usize,
    /// Maximum bytes in the encoded acceptance record and published head.
    pub max_acceptance_bytes: usize,
    /// Maximum number of distinct payload objects.
    pub max_objects: usize,
}

impl Default for DurableAcceptanceBudget {
    fn default() -> Self {
        Self {
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_operation_bytes: MAX_DURABLE_ACCEPTANCE_BYTES,
            max_acceptance_bytes: MAX_DURABLE_ACCEPTANCE_BYTES,
            max_objects: PCC_MAX_OBJECTS,
        }
    }
}

/// Exact logical operation and payload objects to accept.
///
/// Object IDs are not supplied by the caller. They are SHA-384 digests of the
/// exact object bytes, then sorted in canonical order. Duplicate exact objects
/// are coalesced; duplicate IDs with different bytes are refused as conflicting
/// input rather than silently selecting one preimage.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct DurableAcceptanceInput {
    /// Fixed-width writer identity bound into the generation receipt.
    pub writer: Vec<u8>,
    /// Operation position in the owning journal.
    pub operation_position: u64,
    /// Canonical operation bytes. The operation ID is their SHA-384 digest.
    pub operation_bytes: Vec<u8>,
    /// Immutable payload object bytes written before acceptance publication.
    pub object_bytes: Vec<Vec<u8>>,
}

/// Durable acceptance evidence captured by the storage owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedDurableAcceptance {
    /// Canonical PCC durability record with its domain-separated digest populated.
    pub record: ProofRecord,
    /// Typed facts consumed by PCC composition.
    pub facts: PccDurabilityFacts,
}

/// Why durable acceptance could not return an accepted receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum DurableAcceptanceError {
    /// Input violates a fixed width, bound, canonical ordering or layout rule.
    InvalidInput(&'static str),
    /// The canonical stored acceptance record is malformed or internally inconsistent.
    Corrupt(&'static str),
    /// Existing immutable bytes conflict with the content-addressed bytes required here.
    ConflictingBytes(&'static str),
    /// A new operation attempted to reuse or move backward in the operation sequence.
    OperationPositionRegression {
        /// Position currently accepted at the head.
        current: u64,
        /// Position attempted by the new operation.
        attempted: u64,
    },
    /// A compare-and-publish generation/fence race was lost. The winner was not overwritten.
    StaleWriter(StorageFailure),
    /// A storage operation failed before the publication attempt or while no acceptance was published.
    Storage {
        /// Stable stage label for diagnosis.
        stage: &'static str,
        /// Owning storage failure.
        failure: StorageFailure,
    },
    /// Publication may have occurred but a required post-publication fact could not be proven.
    ///
    /// This is fail-closed indeterminate evidence, not acceptance. Reconcile by
    /// exact retry or owner recovery before treating the operation as accepted.
    Indeterminate {
        /// Stable stage label for diagnosis.
        stage: &'static str,
        /// Owning storage failure or integrity failure.
        failure: StorageFailure,
    },
    /// Canonical PCC durability-record construction failed closed.
    Proof(PccRefusal),
    /// The canonical acceptance codec rejected locally constructed or stored bytes.
    Record(RecordError),
}

impl DurableAcceptanceError {
    /// Stable machine-readable code.
    #[doc(hidden)]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_DURABLE_ACCEPTANCE_INPUT",
            Self::Corrupt(_) => "ERR_DURABLE_ACCEPTANCE_CORRUPT",
            Self::ConflictingBytes(_) => "ERR_DURABLE_ACCEPTANCE_CONFLICT",
            Self::OperationPositionRegression { .. } => {
                "ERR_DURABLE_ACCEPTANCE_POSITION_REGRESSION"
            }
            Self::StaleWriter(_) => "ERR_PCC_STALE_WRITER",
            Self::Storage { failure, .. } => failure.code(),
            Self::Indeterminate { .. } => "ERR_DURABLE_ACCEPTANCE_INDETERMINATE",
            Self::Proof(refusal) => refusal.code.as_str(),
            Self::Record(error) => error.kind.code(),
        }
    }
}

impl fmt::Display for DurableAcceptanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field) => write!(f, "{} at {field}", self.code()),
            Self::Corrupt(field) => write!(f, "{} at {field}", self.code()),
            Self::ConflictingBytes(field) => write!(f, "{} at {field}", self.code()),
            Self::OperationPositionRegression { current, attempted } => {
                write!(f, "{} current={current} attempted={attempted}", self.code())
            }
            Self::StaleWriter(failure) => write!(f, "{}: {failure}", self.code()),
            Self::Storage { stage, failure } => {
                write!(f, "{} at {stage}: {failure}", failure.code())
            }
            Self::Indeterminate { stage, failure } => {
                write!(f, "{} at {stage}: {failure}", self.code())
            }
            Self::Proof(refusal) => write!(f, "{refusal}"),
            Self::Record(error) => write!(f, "{error}"),
        }
    }
}

impl Error for DurableAcceptanceError {}

struct PreparedObject<'a> {
    bytes: &'a [u8],
    path: StoragePath,
}

struct PreparedAcceptance<'a> {
    writer: &'a [u8],
    operation_position: u64,
    operation_id: [u8; 48],
    object_ids: Vec<Vec<u8>>,
    objects: Vec<PreparedObject<'a>>,
    record_bytes: Vec<u8>,
    staged_path: StoragePath,
    max_object_bytes: usize,
}

#[doc(hidden)]
pub fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn hex_digit(nibble: u8) -> char {
    match nibble {
        0 => '0',
        1 => '1',
        2 => '2',
        3 => '3',
        4 => '4',
        5 => '5',
        6 => '6',
        7 => '7',
        8 => '8',
        9 => '9',
        10 => 'a',
        11 => 'b',
        12 => 'c',
        13 => 'd',
        14 => 'e',
        _ => 'f',
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(hex_digit(byte >> 4));
        out.push(hex_digit(byte & 0x0f));
    }
    out
}

fn content_path(
    prefix: &StoragePath,
    id: &[u8; 48],
) -> Result<StoragePath, DurableAcceptanceError> {
    let mut encoded = prefix.as_bytes();
    encoded.push(b'/');
    encoded.extend_from_slice(hex_lower(id).as_bytes());
    StoragePath::parse(&encoded).map_err(|_| DurableAcceptanceError::InvalidInput("content path"))
}

fn paths_overlap(left: &StoragePath, right: &StoragePath) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn storage_error(stage: &'static str, failure: StorageFailure) -> DurableAcceptanceError {
    DurableAcceptanceError::Storage { stage, failure }
}

fn indeterminate(stage: &'static str, failure: StorageFailure) -> DurableAcceptanceError {
    DurableAcceptanceError::Indeterminate { stage, failure }
}

#[doc(hidden)]
pub fn encode_acceptance_record(
    writer: &[u8],
    operation_position: u64,
    operation_bytes: &[u8],
    object_ids: &[Vec<u8>],
) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    out.extend_from_slice(DURABLE_ACCEPTANCE_TAG);
    put_b(&mut out, writer)?;
    put_u64(&mut out, operation_position);
    put_b(&mut out, operation_bytes)?;
    put_n(&mut out, object_ids.len())?;
    for object_id in object_ids {
        put_b(&mut out, object_id)?;
    }
    Ok(out)
}

#[derive(Debug)]
#[doc(hidden)]
pub struct DecodedAcceptance {
    writer: Vec<u8>,
    operation_position: u64,
    #[doc(hidden)]
    pub operation_bytes: Vec<u8>,
    object_ids: Vec<Vec<u8>>,
}

#[doc(hidden)]
pub fn decode_acceptance_record(bytes: &[u8]) -> Result<DecodedAcceptance, RecordError> {
    if bytes.len() > MAX_DURABLE_ACCEPTANCE_BYTES {
        return Err(RecordError::new(RecordErrorKind::Malformed, 0));
    }
    let mut reader = Reader::new(bytes);
    reader.tag(DURABLE_ACCEPTANCE_TAG)?;
    let writer = reader.b_exact(48)?.bytes.to_vec();
    let operation_position = reader.u64()?;
    let operation_bytes = reader.b()?.bytes.to_vec();
    let count = usize::try_from(reader.n()?)
        .map_err(|_| RecordError::new(RecordErrorKind::Malformed, reader.pos()))?;
    if count > PCC_MAX_OBJECTS {
        return Err(RecordError::new(RecordErrorKind::Malformed, reader.pos()));
    }
    let mut object_ids = Vec::with_capacity(count);
    let mut previous: Option<Vec<u8>> = None;
    for _ in 0..count {
        let object_id = reader.b_exact(48)?.bytes.to_vec();
        if previous.as_ref().is_some_and(|prior| *prior >= object_id) {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                reader.pos(),
            ));
        }
        previous = Some(object_id.clone());
        object_ids.push(object_id);
    }
    reader.finish()?;
    Ok(DecodedAcceptance {
        writer,
        operation_position,
        operation_bytes,
        object_ids,
    })
}

fn prepare_acceptance<'a, S: StorageFs + ?Sized>(
    storage: &S,
    paths: &DurableAcceptancePaths,
    input: &'a DurableAcceptanceInput,
    budget: &DurableAcceptanceBudget,
) -> Result<PreparedAcceptance<'a>, DurableAcceptanceError> {
    if input.writer.len() != 48 {
        return Err(DurableAcceptanceError::InvalidInput("writer"));
    }
    if input.operation_bytes.is_empty() {
        return Err(DurableAcceptanceError::InvalidInput("operationBytes"));
    }
    if budget.max_object_bytes == 0
        || budget.max_operation_bytes == 0
        || budget.max_acceptance_bytes == 0
        || budget.max_objects == 0
    {
        return Err(DurableAcceptanceError::InvalidInput("budget"));
    }
    if input.operation_bytes.len() > budget.max_operation_bytes {
        return Err(DurableAcceptanceError::InvalidInput("operationBytes"));
    }
    if input.object_bytes.len() > budget.max_objects.min(PCC_MAX_OBJECTS) {
        return Err(DurableAcceptanceError::InvalidInput("objectBytes count"));
    }
    let max_object_bytes = budget.max_object_bytes.min(storage.max_object_bytes());
    let mut by_id: BTreeMap<[u8; 48], &[u8]> = BTreeMap::new();
    for bytes in &input.object_bytes {
        if bytes.len() > max_object_bytes {
            return Err(DurableAcceptanceError::InvalidInput("objectBytes"));
        }
        let id = sha384(bytes);
        match by_id.entry(id) {
            Entry::Vacant(entry) => {
                entry.insert(bytes.as_slice());
            }
            Entry::Occupied(entry) => {
                if *entry.get() != bytes.as_slice() {
                    return Err(DurableAcceptanceError::ConflictingBytes("object id"));
                }
            }
        }
    }

    let mut objects = Vec::with_capacity(by_id.len());
    let mut object_ids = Vec::with_capacity(by_id.len());
    for (id, bytes) in by_id {
        object_ids.push(id.to_vec());
        objects.push(PreparedObject {
            bytes,
            path: paths.object_path(&id)?,
        });
    }

    let operation_id = sha384(&input.operation_bytes);
    let record_bytes = encode_acceptance_record(
        &input.writer,
        input.operation_position,
        &input.operation_bytes,
        &object_ids,
    )
    .map_err(DurableAcceptanceError::Record)?;
    let max_acceptance_bytes = budget
        .max_acceptance_bytes
        .min(storage.max_object_bytes())
        .min(MAX_DURABLE_ACCEPTANCE_BYTES);
    if record_bytes.len() > max_acceptance_bytes {
        return Err(DurableAcceptanceError::InvalidInput("acceptance record"));
    }
    let staged_path = paths.staged_path(&operation_id)?;
    Ok(PreparedAcceptance {
        writer: &input.writer,
        operation_position: input.operation_position,
        operation_id,
        object_ids,
        objects,
        record_bytes,
        staged_path,
        max_object_bytes: budget.max_object_bytes,
    })
}

struct ReadBuffers {
    scratch: Vec<u8>,
    out: Vec<u8>,
}

impl ReadBuffers {
    fn new() -> Self {
        Self {
            scratch: Vec::new(),
            out: Vec::new(),
        }
    }
}

fn read_width<S: StorageFs + ?Sized>(storage: &S, max_object_bytes: usize) -> usize {
    storage.max_read_bytes().min(max_object_bytes)
}

fn read_exact_object<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    len: usize,
    max_object_bytes: usize,
    buffers: &mut ReadBuffers,
) -> Result<(), StorageFailure> {
    let width = read_width(storage, max_object_bytes);
    if width == 0 {
        return Err(StorageFailure::Corrupted);
    }
    buffers.out.clear();
    buffers.out.reserve(len);
    let mut offset = 0u64;
    while buffers.out.len() < len {
        let remaining = len
            .checked_sub(buffers.out.len())
            .ok_or(StorageFailure::Corrupted)?;
        let chunk_len = remaining.min(width);
        if buffers.scratch.len() < chunk_len {
            buffers.scratch.resize(chunk_len, 0);
        }
        let buf = buffers
            .scratch
            .get_mut(..chunk_len)
            .ok_or(StorageFailure::Corrupted)?;
        let count = match storage.read_at(path, offset, buf) {
            Ok(count) => count,
            Err(StorageFailure::OutOfRange) => return Err(StorageFailure::Corrupted),
            Err(failure) => return Err(failure),
        };
        if count == 0 || count > chunk_len {
            return Err(StorageFailure::Corrupted);
        }
        let slice = buf.get(..count).ok_or(StorageFailure::Corrupted)?;
        buffers.out.extend_from_slice(slice);
        let advance = u64::try_from(count).map_err(|_| StorageFailure::BoundsExceeded)?;
        offset = offset
            .checked_add(advance)
            .ok_or(StorageFailure::BoundsExceeded)?;
    }
    let mut probe = [0u8; 1];
    match storage.read_at(path, offset, &mut probe) {
        Ok(0) | Err(StorageFailure::OutOfRange) => Ok(()),
        Ok(_) => Err(StorageFailure::Corrupted),
        Err(failure) => Err(failure),
    }
}

fn read_bounded_object<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    max_bytes: usize,
    expected_len: Option<usize>,
    max_object_bytes: usize,
    buffers: &mut ReadBuffers,
) -> Result<(), StorageFailure> {
    let width = read_width(storage, max_object_bytes);
    if width == 0 {
        return Err(StorageFailure::Corrupted);
    }
    let hard_limit = max_bytes
        .checked_add(1)
        .ok_or(StorageFailure::BoundsExceeded)?;
    buffers.out.clear();
    if let Some(expected) = expected_len {
        buffers.out.reserve(expected.min(max_bytes));
    }
    let mut offset = 0u64;
    loop {
        if buffers.out.len() > max_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        let remaining = hard_limit
            .checked_sub(buffers.out.len())
            .ok_or(StorageFailure::BoundsExceeded)?;
        if remaining == 0 {
            return Err(StorageFailure::BoundsExceeded);
        }
        let chunk_len = remaining.min(width);
        if buffers.scratch.len() < chunk_len {
            buffers.scratch.resize(chunk_len, 0);
        }
        let buf = buffers
            .scratch
            .get_mut(..chunk_len)
            .ok_or(StorageFailure::Corrupted)?;
        let count = match storage.read_at(path, offset, buf) {
            Ok(0) => return Ok(()),
            Ok(count) => count,
            Err(StorageFailure::OutOfRange) => return Ok(()),
            Err(failure) => return Err(failure),
        };
        if count > chunk_len {
            return Err(StorageFailure::Corrupted);
        }
        let next_len = buffers
            .out
            .len()
            .checked_add(count)
            .ok_or(StorageFailure::BoundsExceeded)?;
        if next_len > max_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        let slice = buf.get(..count).ok_or(StorageFailure::Corrupted)?;
        buffers.out.extend_from_slice(slice);
        let advance = u64::try_from(count).map_err(|_| StorageFailure::BoundsExceeded)?;
        offset = offset
            .checked_add(advance)
            .ok_or(StorageFailure::BoundsExceeded)?;
    }
}

#[allow(clippy::too_many_arguments)]
fn ensure_immutable_bytes<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    bytes: &[u8],
    max_object_bytes: usize,
    error_stage: &'static str,
    conflict_field: &'static str,
    indeterminate_evidence: bool,
    buffers: &mut ReadBuffers,
) -> Result<(), DurableAcceptanceError> {
    match storage.create_exclusive(path, bytes) {
        Ok(()) => return Ok(()),
        Err(StorageFailure::AlreadyExists) => {}
        Err(failure) => {
            return Err(if indeterminate_evidence {
                indeterminate(error_stage, failure)
            } else {
                storage_error(error_stage, failure)
            });
        }
    }
    verify_immutable_bytes(
        storage,
        path,
        bytes,
        max_object_bytes,
        error_stage,
        conflict_field,
        indeterminate_evidence,
        buffers,
    )
}

fn sync_directory<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    stage: &'static str,
    indeterminate_evidence: bool,
) -> Result<(), DurableAcceptanceError> {
    storage.sync_dir(path).map_err(|failure| {
        if indeterminate_evidence {
            indeterminate(stage, failure)
        } else {
            storage_error(stage, failure)
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_immutable_bytes<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    bytes: &[u8],
    max_object_bytes: usize,
    stage: &'static str,
    conflict_field: &'static str,
    indeterminate_evidence: bool,
    buffers: &mut ReadBuffers,
) -> Result<(), DurableAcceptanceError> {
    match read_bounded_object(
        storage,
        path,
        bytes.len(),
        Some(bytes.len()),
        max_object_bytes,
        buffers,
    ) {
        Ok(()) => {}
        Err(StorageFailure::BoundsExceeded) => {
            return Err(DurableAcceptanceError::ConflictingBytes(conflict_field));
        }
        Err(failure) => {
            return Err(if indeterminate_evidence {
                indeterminate(stage, failure)
            } else {
                storage_error(stage, failure)
            });
        }
    }
    if buffers.out.as_slice() == bytes {
        Ok(())
    } else {
        Err(DurableAcceptanceError::ConflictingBytes(conflict_field))
    }
}

fn write_and_sync_pre_publication<S: StorageFs + ?Sized>(
    storage: &mut S,
    paths: &DurableAcceptancePaths,
    prepared: &PreparedAcceptance<'_>,
    indeterminate_evidence: bool,
    buffers: &mut ReadBuffers,
) -> Result<(), DurableAcceptanceError> {
    if !prepared.objects.is_empty() {
        let batch: Vec<(&StoragePath, &[u8])> = prepared
            .objects
            .iter()
            .map(|object| (&object.path, object.bytes))
            .collect();
        let outcomes = storage.create_exclusive_batch(&batch).map_err(|failure| {
            if indeterminate_evidence {
                indeterminate("object write", failure)
            } else {
                storage_error("object write", failure)
            }
        })?;
        if outcomes.len() != prepared.objects.len() {
            let failure =
                StorageFailure::Backend(BackendError::new(BackendErrorKind::ProtocolViolation));
            return Err(if indeterminate_evidence {
                indeterminate("object write", failure)
            } else {
                storage_error("object write", failure)
            });
        }
        for (object, outcome) in prepared.objects.iter().zip(outcomes) {
            if outcome == CreateExclusiveOutcome::AlreadyExists {
                verify_immutable_bytes(
                    storage,
                    &object.path,
                    object.bytes,
                    prepared.max_object_bytes,
                    "object write",
                    "payload object",
                    indeterminate_evidence,
                    buffers,
                )?;
            }
        }
        sync_directory(
            storage,
            &paths.objects_prefix,
            "object directory sync",
            indeterminate_evidence,
        )?;
        for object in &prepared.objects {
            verify_immutable_bytes(
                storage,
                &object.path,
                object.bytes,
                prepared.max_object_bytes,
                "object data reread",
                "payload object",
                indeterminate_evidence,
                buffers,
            )?;
        }
    }

    ensure_immutable_bytes(
        storage,
        &prepared.staged_path,
        &prepared.record_bytes,
        prepared.max_object_bytes,
        "staged acceptance write",
        "staged acceptance",
        indeterminate_evidence,
        buffers,
    )?;
    sync_directory(
        storage,
        &paths.staged_prefix,
        "staged directory sync",
        indeterminate_evidence,
    )?;
    verify_immutable_bytes(
        storage,
        &prepared.staged_path,
        &prepared.record_bytes,
        prepared.max_object_bytes,
        "staged acceptance reread",
        "staged acceptance",
        indeterminate_evidence,
        buffers,
    )
}

fn acceptance_facts(
    outcome: PccDurabilityOutcome,
    prepared: &PreparedAcceptance<'_>,
    receipt: PublishReceipt,
    append_reread: [u8; 48],
    staged_reread: [u8; 48],
    published_reread: [u8; 48],
) -> PccDurabilityFacts {
    PccDurabilityFacts {
        outcome,
        operation_id: prepared.operation_id.to_vec(),
        operation_position: prepared.operation_position,
        object_ids: prepared.object_ids.clone(),
        append_operation_id: prepared.operation_id.to_vec(),
        append_journal_sequence: prepared.operation_position,
        append_reread: append_reread.to_vec(),
        append_status: DURABLE_ACCEPTANCE_STATUS_DURABLE.to_vec(),
        generation_writer: prepared.writer.to_vec(),
        generation: receipt.generation,
        fence: receipt.fence.get(),
        compared: true,
        data_sync: true,
        directory_sync: true,
        staged_reread: staged_reread.to_vec(),
        published_reread: published_reread.to_vec(),
    }
}

fn captured_durable_acceptance(
    facts: PccDurabilityFacts,
) -> Result<CapturedDurableAcceptance, DurableAcceptanceError> {
    let mut fields = DurabilityRecordFields::from_facts(&facts, vec![0; 48]);
    let unsigned = durability_record(fields.clone()).map_err(DurableAcceptanceError::Proof)?;
    let digest = durability_digest(&unsigned).map_err(DurableAcceptanceError::Proof)?;
    fields.durability_digest = digest.to_vec();
    let record = durability_record(fields).map_err(DurableAcceptanceError::Proof)?;
    Ok(CapturedDurableAcceptance { record, facts })
}

fn publish_mode(metadata: Option<StorageObjectMetadata>) -> PublishMode {
    match metadata {
        Some(metadata) => PublishMode::ReplaceExpected {
            generation: metadata.generation,
            fence: metadata.fence,
        },
        None => PublishMode::NoReplace,
    }
}

fn is_stale_publish_failure(failure: StorageFailure) -> bool {
    matches!(
        failure,
        StorageFailure::AlreadyExists
            | StorageFailure::GenerationMismatch { .. }
            | StorageFailure::FenceMismatch { .. }
    )
}

fn complete_exact_retry<S: StorageFs + ?Sized>(
    storage: &mut S,
    paths: &DurableAcceptancePaths,
    prepared: &PreparedAcceptance<'_>,
    buffers: &mut ReadBuffers,
) -> Result<CapturedDurableAcceptance, DurableAcceptanceError> {
    write_and_sync_pre_publication(storage, paths, prepared, true, buffers)?;
    sync_directory(
        storage,
        &paths.acceptance_head.parent(),
        "acceptance directory sync",
        true,
    )?;
    let metadata = storage
        .stat(&paths.acceptance_head)
        .map_err(|failure| indeterminate("acceptance stat", failure))?;
    read_exact_object(
        storage,
        &paths.acceptance_head,
        prepared.record_bytes.len(),
        prepared.max_object_bytes,
        buffers,
    )
    .map_err(|failure| indeterminate("published acceptance reread", failure))?;
    if buffers.out.as_slice() != prepared.record_bytes.as_slice() {
        return Err(indeterminate(
            "published acceptance reread",
            StorageFailure::Corrupted,
        ));
    }
    let receipt = PublishReceipt {
        generation: metadata.generation,
        fence: metadata.fence,
    };
    let acceptance_digest = sha384(&prepared.record_bytes);
    captured_durable_acceptance(acceptance_facts(
        PccDurabilityOutcome::ExactRetry,
        prepared,
        receipt,
        acceptance_digest,
        acceptance_digest,
        acceptance_digest,
    ))
}

/// Captures durable acceptance facts for one operation using `StorageFs`.
///
/// The operation is accepted only after payload objects and the staged
/// acceptance record have been created, their directories synchronized, their
/// bytes independently reread, the acceptance-head compare-and-publish has
/// succeeded, the head directory has synchronized, and the published bytes
/// have been independently reread. Any error before the head publish leaves
/// the head untouched. Immutable orphaned payload or staged objects are not
/// acceptance publication and may be reused by an exact retry.
///
/// If the head already contains the exact canonical acceptance record, the
/// result is [`PccDurabilityOutcome::ExactRetry`]. If a concurrent writer wins
/// the generation/fence comparison, the error is
/// [`DurableAcceptanceError::StaleWriter`] and the winner's head bytes are not
/// modified by this writer.
#[doc(hidden)]
pub fn capture_durable_acceptance<S: StorageFs + ?Sized>(
    storage: &mut S,
    paths: &DurableAcceptancePaths,
    input: &DurableAcceptanceInput,
    budget: &DurableAcceptanceBudget,
) -> Result<CapturedDurableAcceptance, DurableAcceptanceError> {
    let prepared = prepare_acceptance(storage, paths, input, budget)?;
    let mut buffers = ReadBuffers::new();

    let initial_metadata = match storage.stat(&paths.acceptance_head) {
        Ok(metadata) => Some(metadata),
        Err(StorageFailure::NotFound) => None,
        Err(failure) => return Err(storage_error("acceptance stat", failure)),
    };
    let current = if initial_metadata.is_some() {
        read_bounded_object(
            storage,
            &paths.acceptance_head,
            MAX_DURABLE_ACCEPTANCE_BYTES,
            None,
            prepared.max_object_bytes,
            &mut buffers,
        )
        .map_err(|failure| storage_error("acceptance head reread", failure))?;
        let decoded = decode_acceptance_record(&buffers.out)
            .map_err(|_| DurableAcceptanceError::Corrupt("acceptance head"))?;
        Some(decoded)
    } else {
        None
    };

    if let Some(decoded) = &current {
        let exact = decoded.writer == input.writer
            && decoded.operation_position == input.operation_position
            && decoded.operation_bytes == input.operation_bytes
            && decoded.object_ids == prepared.object_ids;
        if exact {
            if buffers.out.as_slice() != prepared.record_bytes.as_slice() {
                return Err(DurableAcceptanceError::Corrupt("acceptance head"));
            }
            return complete_exact_retry(storage, paths, &prepared, &mut buffers);
        }
        if decoded.operation_position >= input.operation_position {
            return Err(DurableAcceptanceError::OperationPositionRegression {
                current: decoded.operation_position,
                attempted: input.operation_position,
            });
        }
    }

    write_and_sync_pre_publication(storage, paths, &prepared, false, &mut buffers)?;
    let staged_reread = sha384(&prepared.record_bytes);
    let mode = publish_mode(initial_metadata);
    let publish_receipt =
        match storage.publish(&paths.acceptance_head, &prepared.record_bytes, mode) {
            Ok(receipt) => receipt,
            Err(failure) if is_stale_publish_failure(failure) => {
                return Err(DurableAcceptanceError::StaleWriter(failure));
            }
            Err(failure) => return Err(indeterminate("acceptance publish", failure)),
        };

    sync_directory(
        storage,
        &paths.acceptance_head.parent(),
        "acceptance directory sync",
        true,
    )?;
    let metadata = storage
        .stat(&paths.acceptance_head)
        .map_err(|failure| indeterminate("acceptance stat", failure))?;
    if metadata.generation != publish_receipt.generation {
        return Err(DurableAcceptanceError::StaleWriter(
            StorageFailure::GenerationMismatch {
                expected: publish_receipt.generation,
                actual: metadata.generation,
            },
        ));
    }
    if metadata.fence != publish_receipt.fence {
        return Err(DurableAcceptanceError::StaleWriter(
            StorageFailure::FenceMismatch {
                expected: publish_receipt.fence.get(),
                actual: metadata.fence.get(),
            },
        ));
    }
    read_exact_object(
        storage,
        &paths.acceptance_head,
        prepared.record_bytes.len(),
        prepared.max_object_bytes,
        &mut buffers,
    )
    .map_err(|failure| indeterminate("published acceptance reread", failure))?;
    if buffers.out.as_slice() != prepared.record_bytes.as_slice() {
        return Err(indeterminate(
            "published acceptance reread",
            StorageFailure::Corrupted,
        ));
    }
    let published_reread = sha384(&buffers.out);
    captured_durable_acceptance(acceptance_facts(
        PccDurabilityOutcome::Durable,
        &prepared,
        publish_receipt,
        published_reread,
        staged_reread,
        published_reread,
    ))
}
