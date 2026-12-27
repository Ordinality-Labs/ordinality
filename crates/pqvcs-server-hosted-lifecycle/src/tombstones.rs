//! Durable regional redaction tombstones and anti-resurrection fences (M4 task 5.17).
//!
//! The tombstone log is a safety-critical append-only mirror of already witnessed
//! `redaction/v1` records. This module does not decide whether a record is
//! authorized: signatures, sequencer order, legal-hold adjudication and physical
//! deletion belong to their owning tasks. It provides the narrower invariant the
//! object plane needs before it touches bytes:
//!
//! * an accepted transition is appended as one framed immutable entry;
//! * the complete replacement image is compare-published, verified after write,
//!   and its parent directory is synchronized before a sync receipt exists;
//! * replay starts at the exact caller-pinned tip and validates the canonical
//!   record chain, generation succession, copy inventory continuity, status
//!   digest chain and completion evidence;
//! * object reads, uploads, copies/imports and restores consult the resulting
//!   independently pinned fence before object bytes are read or published.
//!
//! Cancellation never erases the witnessed tombstone. A canceled object may be
//! read only when the caller separately proves continuous retention and access
//! authorization; it may never be re-uploaded, copied, imported or restored as a
//! way to bypass the anti-resurrection rule. Marker assurance is therefore never
//! represented as raw-content assurance or global erasure assurance.
//!
//! Replay validates payload canonicality, transition shape, inventory continuity
//! and digest chaining. It does not invent the missing external facts: initial
//! copy-inventory completeness, copy acknowledgement signatures, legal-hold
//! acquire/release sets, journal witnesses and authorization signatures remain
//! inputs owned by the marker, legal-hold, regional-proof and physical-disposal
//! tasks.
//!
//! Design references: "Redaction [CP-9]", G-13, R 13.1-13.4. Evidence: AT-C03,
//! V-RED-01-07.

use std::collections::BTreeMap;
use std::fmt;

use crate::closure_backup::RedactionFence;
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{
    put_b, put_n, put_u64, HashAlg, RecordError, TypedId, MAX_LIST_ITEMS, MAX_RECORD_BYTES,
};
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_ops_core::group_boundary::crc32c;
use pqvcs_server_ops_core::redaction::{CopyRow, Redaction};
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;

/// Internal storage tag for a tombstone log image.
pub const TOMBSTONE_LOG_TAG: &[u8] = b"TMS1";
/// Maximum number of framed tombstone entries in one regional log.
pub const MAX_TOMBSTONE_ENTRIES: usize = MAX_LIST_ITEMS;
/// Maximum tombstone log image size accepted by this module.
pub const MAX_TOMBSTONE_LOG_BYTES: usize = 16_777_216;

const EMPTY_PIN_CONTEXT: &[u8] = b"pqvcs/tombstone-empty/1\0";
const ENTRY_PIN_CONTEXT: &[u8] = b"pqvcs/tombstone-entry/1\0";
#[doc(hidden)]
pub const HEADER_LEN: usize = 12;
const FRAME_CRC_LEN: usize = 4;
const INDEX_LEN: usize = 8;
const B_LEN: usize = 4;

fn alg_code(alg: HashAlg) -> u64 {
    match alg {
        HashAlg::Sha384 => 384,
        HashAlg::Sha512 => 512,
    }
}

fn hash_or_unavailable(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
) -> Result<Vec<u8>, TombstoneError> {
    let digest = hasher
        .hash(alg, bytes)
        .ok_or(TombstoneError::HashUnavailable)?;
    if digest.len() == alg.width() {
        Ok(digest)
    } else {
        Err(TombstoneError::HashUnavailable)
    }
}

fn put_context_u64(out: &mut Vec<u8>, context: &[u8], value: u64) {
    out.extend_from_slice(context);
    put_u64(out, value);
}

#[doc(hidden)]
pub fn entry_preimage(
    index: u64,
    previous: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, TombstoneError> {
    let mut out = Vec::new();
    out.extend_from_slice(ENTRY_PIN_CONTEXT);
    put_u64(&mut out, index);
    put_b(&mut out, previous).map_err(|_| TombstoneError::InvalidInput("pin preimage bound"))?;
    put_b(&mut out, payload).map_err(|_| TombstoneError::InvalidInput("pin preimage bound"))?;
    Ok(out)
}

fn checked_end(position: usize, len: usize) -> Result<usize, TombstoneError> {
    position
        .checked_add(len)
        .ok_or(TombstoneError::Corrupt("tombstone log length overflow"))
}

fn take<'a>(bytes: &'a [u8], position: &mut usize, len: usize) -> Result<&'a [u8], TombstoneError> {
    let end = checked_end(*position, len)?;
    let out = bytes
        .get(*position..end)
        .ok_or(TombstoneError::Corrupt("truncated tombstone frame"))?;
    *position = end;
    Ok(out)
}

fn read_u32(bytes: &[u8], position: &mut usize) -> Result<u32, TombstoneError> {
    let raw = take(bytes, position, 4)?;
    let mut fixed = [0u8; 4];
    fixed.copy_from_slice(raw);
    Ok(u32::from_be_bytes(fixed))
}

fn read_u64_raw(bytes: &[u8], position: &mut usize) -> Result<u64, TombstoneError> {
    let raw = take(bytes, position, 8)?;
    let mut fixed = [0u8; 8];
    fixed.copy_from_slice(raw);
    Ok(u64::from_be_bytes(fixed))
}

fn region_ok(bytes: &[u8]) -> bool {
    (2..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| matches!(*byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn publication_error(error: StorageFailure) -> TombstoneError {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => TombstoneError::PublicationConflict(error),
        other => TombstoneError::Storage(other),
    }
}

/// A durable pin for the exact tombstone-log tip.
///
/// The digest chains every framed payload in order. `entry_count` and `end`
/// distinguish a prefix from the complete independently pinned feed, so a stale
/// or truncated feed cannot satisfy a newer pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TombstonePin {
    /// Number of entries committed by this pin.
    pub entry_count: u64,
    /// Exact byte length of the pinned log image.
    pub end: u64,
    /// Chain digest under the log's native hash algorithm.
    pub digest: TypedId,
}

impl TombstonePin {
    /// Computes the pin of the initialized, empty log for `alg`.
    pub fn empty(hasher: &dyn NativeHasher, alg: HashAlg) -> Result<Self, TombstoneError> {
        let mut preimage = Vec::new();
        put_context_u64(&mut preimage, EMPTY_PIN_CONTEXT, alg_code(alg));
        let digest = hash_or_unavailable(hasher, alg, &preimage)?;
        Ok(Self {
            entry_count: 0,
            end: u64::try_from(HEADER_LEN)
                .map_err(|_| TombstoneError::InvalidInput("tombstone header length"))?,
            digest: TypedId { alg, digest },
        })
    }
}

/// External scope and tip pins required for a regional replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TombstoneReplayPins {
    /// Authority domain whose tombstone log is being replayed.
    pub domain: [u8; 16],
    /// Authority journal whose sequencer witnessed the records.
    pub journal: [u8; 16],
    /// Regional tag, in the same ASCII shape as `redaction/v1`.
    pub region: Vec<u8>,
    /// Native object hash algorithm for this authority lane.
    pub native_hash: HashAlg,
    /// Independently pinned exact log tip.
    pub tip: TombstonePin,
}

/// Why a tombstone operation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TombstoneError {
    /// A caller supplied structurally invalid input; the field is a stable detail.
    InvalidInput(&'static str),
    /// A redaction payload failed its exact registered codec.
    Decode(RecordError),
    /// The framed log is malformed or not canonical; the field is stable detail.
    Corrupt(&'static str),
    /// The log exists but does not match the independently pinned tip.
    PinMismatch,
    /// The tombstone log required by the pin is absent.
    MissingFeed,
    /// A phase, generation, digest-chain or copy-inventory rule was violated.
    Transition(&'static str),
    /// A concurrent or stale publication conflicted with the expected image.
    PublicationConflict(StorageFailure),
    /// A storage operation failed.
    Storage(StorageFailure),
    /// The injected native hash implementation did not support the pinned algorithm.
    HashUnavailable,
    /// The object operation is blocked by a witnessed tombstone.
    AccessBlocked {
        /// Operation that was attempted.
        operation: TombstoneAccessOperation,
        /// Latest redaction phase for the object.
        phase: u64,
        /// Whether the operation would reintroduce bytes.
        resurrection: bool,
    },
}

impl TombstoneError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_TOMBSTONE_INVALID_INPUT",
            Self::Decode(_) => "ERR_TOMBSTONE_DECODE",
            Self::Corrupt(_) => "ERR_TOMBSTONE_CORRUPT",
            Self::PinMismatch => "ERR_TOMBSTONE_PIN_MISMATCH",
            Self::MissingFeed => "ERR_TOMBSTONE_MISSING_FEED",
            Self::Transition(_) => "ERR_TOMBSTONE_TRANSITION",
            Self::PublicationConflict(_) => "ERR_TOMBSTONE_PUBLICATION_CONFLICT",
            Self::Storage(failure) => failure.code(),
            Self::HashUnavailable => "ERR_TOMBSTONE_HASH_UNAVAILABLE",
            Self::AccessBlocked { resurrection, .. } => {
                if *resurrection {
                    "ERR_TOMBSTONE_RESURRECTION_REFUSED"
                } else {
                    "ERR_TOMBSTONE_ACCESS_BLOCKED"
                }
            }
        }
    }
}

impl fmt::Display for TombstoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for TombstoneError {}

impl From<RecordError> for TombstoneError {
    fn from(value: RecordError) -> Self {
        Self::Decode(value)
    }
}

impl From<StorageFailure> for TombstoneError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

/// Object operation gated by a tombstone fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TombstoneAccessOperation {
    /// Read bytes that have survived continuously in an existing copy.
    ReadSurvivingCopy,
    /// Upload or dedup-publish object bytes.
    Upload,
    /// Copy or import object bytes from another location.
    CopyOrImport,
    /// Restore object bytes from backup or another snapshot.
    Restore,
}

/// Caller-supplied evidence for the narrow canceled-and-retained read case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RetentionEvidence {
    /// The caller proved bytes survived continuously; restore or reupload did not occur.
    pub continuous_retention_proven: bool,
    /// The caller independently authorized access to those surviving bytes.
    pub access_authorized: bool,
}

/// Coarse public assurance represented by a latest tombstone state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TombstoneStatus {
    /// Logical tombstone exists; unlink has not been authorized.
    LogicallyTombstoned,
    /// Unlink fence or purge intent exists.
    UnlinkFenced,
    /// Purge is partially complete or copy state is uncertain.
    PartialOrUnknown,
    /// An overriding hold retains remaining bytes.
    Held,
    /// Latest structurally complete status at the recorded observed cut only.
    ///
    /// This is not independent certification: copy acknowledgement signatures,
    /// legal-hold facts and witnessed receipts are verified by their owning tasks.
    CompleteAtCut,
    /// Redaction was canceled; raw-content assurance is separate and never implied.
    Canceled,
    /// This generation was superseded by a replacement authorization.
    Superseded,
}

impl TombstoneStatus {
    fn from_phase(phase: u64) -> Self {
        match phase {
            1 => Self::LogicallyTombstoned,
            2 => Self::UnlinkFenced,
            3 => Self::PartialOrUnknown,
            4 => Self::Held,
            5 => Self::CompleteAtCut,
            6 => Self::Canceled,
            _ => Self::Superseded,
        }
    }

    /// Whether the latest structural status is complete-at-cut.
    pub const fn is_complete_at_cut(self) -> bool {
        matches!(self, Self::CompleteAtCut)
    }
}

/// Latest replayed state for one original object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TombstoneObjectState {
    /// Original object identifier.
    pub original: TypedId,
    /// Original object sequence from the first witnessed record.
    pub original_seq: u64,
    /// Current tombstone generation.
    pub generation: u64,
    /// Current redaction phase.
    pub phase: u64,
    /// Current redaction reason.
    pub reason: u64,
    /// Regional tag.
    pub region: Vec<u8>,
    /// Coarse assurance class; never global-erasure assurance.
    pub status: TombstoneStatus,
    /// Complete sorted copy inventory from the latest status.
    pub copy_rows: Vec<CopyRow>,
}

impl TombstoneObjectState {
    /// The anti-resurrection fence for this object.
    pub fn fence(&self) -> RedactionFence {
        RedactionFence {
            object: self.original.clone(),
            tombstone_generation: self.generation,
        }
    }
}

/// One replayed framed tombstone entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedTombstone {
    /// Zero-based entry index.
    pub index: u64,
    /// Exact canonical `redaction/v1` payload bytes.
    pub payload: Vec<u8>,
    /// Decoded payload.
    pub redaction: Redaction,
    /// Tip pin immediately after this entry.
    pub pin: TombstonePin,
}

type CopyInventory = Vec<([u8; 16], [u8; 48])>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct VersionReplay {
    original_seq: u64,
    generation: u64,
    phase: u64,
    reason: u64,
    region: Vec<u8>,
    observed_cut: u64,
    inventory: CopyInventory,
    copy_rows: Vec<CopyRow>,
    payload_digest: Vec<u8>,
    authorization_digest: Vec<u8>,
}

/// Complete validated replay of one independently pinned tombstone log.
#[derive(Debug, Clone)]
pub struct TombstoneReplay {
    pins: TombstoneReplayPins,
    entries: Vec<ReplayedTombstone>,
    versions: BTreeMap<TypedId, VersionReplay>,
}

impl TombstoneReplay {
    /// Exact validated tip pin.
    pub fn pin(&self) -> &TombstonePin {
        &self.pins.tip
    }

    /// All replayed entries in append order.
    pub fn entries(&self) -> &[ReplayedTombstone] {
        &self.entries
    }

    /// Latest state for `object`, if any tombstone was witnessed.
    pub fn state(&self, object: &TypedId) -> Option<TombstoneObjectState> {
        self.versions
            .get(object)
            .map(|version| TombstoneObjectState {
                original: object.clone(),
                original_seq: version.original_seq,
                generation: version.generation,
                phase: version.phase,
                reason: version.reason,
                region: version.region.clone(),
                status: TombstoneStatus::from_phase(version.phase),
                copy_rows: version.copy_rows.clone(),
            })
    }

    /// All current object states in deterministic object order.
    pub fn states(&self) -> Vec<TombstoneObjectState> {
        self.versions
            .keys()
            .filter_map(|object| self.state(object))
            .collect()
    }

    /// Current anti-resurrection fences for closure, backup, upload and restore verification.
    pub fn redaction_fences(&self) -> Vec<RedactionFence> {
        self.states()
            .iter()
            .map(TombstoneObjectState::fence)
            .collect()
    }

    /// Gates one object access operation after replay and before object bytes are touched.
    ///
    /// Any witnessed tombstone blocks upload, copy/import and restore because those
    /// operations are reintroduction vectors. Reads are blocked for active and
    /// terminal redactions. The only narrow exception is a canceled record for
    /// which the caller separately proves continuous retention and access
    /// authorization. The module intentionally has no "global erasure" outcome.
    pub fn check_access(
        &self,
        object: &TypedId,
        operation: TombstoneAccessOperation,
        evidence: RetentionEvidence,
    ) -> Result<(), TombstoneError> {
        let Some(version) = self.versions.get(object) else {
            return Ok(());
        };
        let canceled_survivor_read = version.phase == 6
            && operation == TombstoneAccessOperation::ReadSurvivingCopy
            && evidence.continuous_retention_proven
            && evidence.access_authorized;
        if canceled_survivor_read {
            return Ok(());
        }
        Err(TombstoneError::AccessBlocked {
            operation,
            phase: version.phase,
            resurrection: !matches!(operation, TombstoneAccessOperation::ReadSurvivingCopy),
        })
    }

    fn contains_payload(&self, payload: &[u8]) -> Option<u64> {
        self.entries
            .iter()
            .find(|entry| entry.payload == payload)
            .map(|entry| entry.index)
    }
}

fn validate_inventory(rows: &[CopyRow]) -> Result<CopyInventory, TombstoneError> {
    if rows.is_empty() {
        return Err(TombstoneError::Transition("empty copy inventory"));
    }
    Ok(rows.iter().map(|row| (row.copy_id, row.ack_key)).collect())
}

fn digest_payload(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    payload: &[u8],
) -> Result<Vec<u8>, TombstoneError> {
    hash_or_unavailable(hasher, alg, payload)
}

fn validate_next(
    versions: &mut BTreeMap<TypedId, VersionReplay>,
    pins: &TombstoneReplayPins,
    redaction: &Redaction,
    payload: &[u8],
    hasher: &dyn NativeHasher,
) -> Result<(), TombstoneError> {
    if redaction.ctx.domain != pins.domain {
        return Err(TombstoneError::Transition("domain pin mismatch"));
    }
    if redaction.ctx.journal != pins.journal {
        return Err(TombstoneError::Transition("journal pin mismatch"));
    }
    if redaction.region != pins.region {
        return Err(TombstoneError::Transition("region pin mismatch"));
    }
    if redaction.original.alg != pins.native_hash {
        return Err(TombstoneError::Transition("object hash algorithm mismatch"));
    }
    if !redaction.prev_status_digest.is_empty()
        && redaction.prev_status_digest.len() != pins.native_hash.width()
    {
        return Err(TombstoneError::Transition("previous status digest width"));
    }
    if !redaction.auth_digest_ref.is_empty()
        && redaction.auth_digest_ref.len() != pins.native_hash.width()
    {
        return Err(TombstoneError::Transition("authorization digest width"));
    }

    let inventory = validate_inventory(&redaction.copy_rows)?;
    let payload_digest = digest_payload(hasher, pins.native_hash, payload)?;
    let Some(previous) = versions.get(&redaction.original).cloned() else {
        if redaction.phase != 1 {
            return Err(TombstoneError::Transition(
                "first phase is not authorization",
            ));
        }
        if !redaction.prev_status_digest.is_empty() {
            return Err(TombstoneError::Transition(
                "first authorization has a predecessor",
            ));
        }
        versions.insert(
            redaction.original.clone(),
            VersionReplay {
                original_seq: redaction.original_seq,
                generation: redaction.generation,
                phase: redaction.phase,
                reason: redaction.reason,
                region: redaction.region.clone(),
                observed_cut: redaction.observed_cut,
                inventory,
                copy_rows: redaction.copy_rows.clone(),
                payload_digest: payload_digest.clone(),
                authorization_digest: payload_digest,
            },
        );
        return Ok(());
    };

    if previous.original_seq != redaction.original_seq {
        return Err(TombstoneError::Transition(
            "original sequence changed for object bytes",
        ));
    }
    if previous.region != redaction.region {
        return Err(TombstoneError::Transition(
            "region changed within object history",
        ));
    }
    if previous.inventory != inventory {
        return Err(TombstoneError::Transition("copy inventory changed"));
    }
    if redaction.observed_cut < previous.observed_cut {
        return Err(TombstoneError::Transition("observed cut regressed"));
    }

    if redaction.generation == previous.generation {
        redaction
            .check_transition(Some(previous.phase))
            .map_err(|_| TombstoneError::Transition("illegal phase transition"))?;
        if redaction.prev_status_digest != previous.payload_digest {
            return Err(TombstoneError::Transition(
                "previous status digest mismatch",
            ));
        }
        if redaction.auth_digest_ref != previous.authorization_digest {
            return Err(TombstoneError::Transition("authorization digest mismatch"));
        }
    } else {
        let expected_generation = previous
            .generation
            .checked_add(1)
            .ok_or(TombstoneError::Transition("generation overflow"))?;
        if previous.phase != 7
            || redaction.generation != expected_generation
            || redaction.phase != 1
            || redaction.reason != 1
        {
            return Err(TombstoneError::Transition("generation succession violated"));
        }
        if redaction.prev_status_digest != previous.payload_digest {
            return Err(TombstoneError::Transition(
                "replacement predecessor digest mismatch",
            ));
        }
        if !redaction.auth_digest_ref.is_empty() {
            return Err(TombstoneError::Transition(
                "replacement authorization reference",
            ));
        }
    }

    if redaction.phase == 5
        && !redaction
            .copy_rows
            .iter()
            .all(|row| row.outcome == 2 && !row.ack.is_empty())
    {
        return Err(TombstoneError::Transition(
            "complete purge lacks removed copy acknowledgements",
        ));
    }

    versions.insert(
        redaction.original.clone(),
        VersionReplay {
            original_seq: redaction.original_seq,
            generation: redaction.generation,
            phase: redaction.phase,
            reason: redaction.reason,
            region: redaction.region.clone(),
            observed_cut: redaction.observed_cut,
            inventory,
            copy_rows: redaction.copy_rows.clone(),
            authorization_digest: if redaction.phase == 1 {
                payload_digest.clone()
            } else {
                previous.authorization_digest
            },
            payload_digest,
        },
    );
    Ok(())
}

#[doc(hidden)]
pub fn frame_encode(index: u64, payload: &[u8]) -> Result<Vec<u8>, TombstoneError> {
    let mut body = Vec::new();
    put_u64(&mut body, index);
    put_b(&mut body, payload).map_err(|_| TombstoneError::InvalidInput("frame payload bound"))?;
    let mut frame = Vec::new();
    put_n(&mut frame, body.len())
        .map_err(|_| TombstoneError::InvalidInput("frame length bound"))?;
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&crc32c(&body).to_be_bytes());
    Ok(frame)
}

#[doc(hidden)]
pub fn log_header(alg: HashAlg) -> Vec<u8> {
    let mut out = Vec::from(TOMBSTONE_LOG_TAG);
    put_u64(&mut out, alg_code(alg));
    out
}

#[doc(hidden)]
pub fn parse_frame<'a>(
    bytes: &'a [u8],
    position: &mut usize,
) -> Result<(u64, &'a [u8], usize), TombstoneError> {
    let frame_start = *position;
    let body_len_u32 = read_u32(bytes, position)?;
    let body_len = usize::try_from(body_len_u32)
        .map_err(|_| TombstoneError::Corrupt("frame length does not fit"))?;
    if body_len < INDEX_LEN.saturating_add(B_LEN)
        || body_len
            > MAX_RECORD_BYTES
                .saturating_add(INDEX_LEN)
                .saturating_add(B_LEN)
    {
        return Err(TombstoneError::Corrupt("frame length outside bound"));
    }
    let body = take(bytes, position, body_len)?;
    let crc_bytes = take(bytes, position, FRAME_CRC_LEN)?;
    let mut crc_fixed = [0u8; 4];
    crc_fixed.copy_from_slice(crc_bytes);
    if crc32c(body) != u32::from_be_bytes(crc_fixed) {
        return Err(TombstoneError::Corrupt("frame checksum mismatch"));
    }
    let mut body_position = 0usize;
    let index = read_u64_raw(body, &mut body_position)?;
    let payload_len_u32 = read_u32(body, &mut body_position)?;
    let payload_len = usize::try_from(payload_len_u32)
        .map_err(|_| TombstoneError::Corrupt("payload length does not fit"))?;
    let payload = take(body, &mut body_position, payload_len)?;
    if body_position != body.len() {
        return Err(TombstoneError::Corrupt("frame trailing bytes"));
    }
    let frame_len = position
        .checked_sub(frame_start)
        .ok_or(TombstoneError::Corrupt("frame length underflow"))?;
    Ok((index, payload, frame_len))
}

#[doc(hidden)]
pub fn decode_log(
    bytes: &[u8],
    pins: &TombstoneReplayPins,
    hasher: &dyn NativeHasher,
) -> Result<TombstoneReplay, TombstoneError> {
    if bytes.len() > MAX_TOMBSTONE_LOG_BYTES {
        return Err(TombstoneError::Corrupt("tombstone log bound exceeded"));
    }
    let header = log_header(pins.native_hash);
    if bytes.len() < HEADER_LEN || bytes.get(..HEADER_LEN) != Some(header.as_slice()) {
        return Err(TombstoneError::Corrupt("tombstone log header mismatch"));
    }
    let empty = TombstonePin::empty(hasher, pins.native_hash)?;
    let mut previous_digest = empty.digest.digest.clone();
    let mut entries = Vec::new();
    let mut versions = BTreeMap::new();
    let mut position = HEADER_LEN;
    while position < bytes.len() {
        let frame_start = position;
        let (index, payload, _frame_len) = parse_frame(bytes, &mut position)?;
        if entries.len() >= MAX_TOMBSTONE_ENTRIES {
            return Err(TombstoneError::Corrupt("tombstone entry count exceeded"));
        }
        if index
            != u64::try_from(entries.len())
                .map_err(|_| TombstoneError::Corrupt("entry index does not fit"))?
        {
            return Err(TombstoneError::Corrupt("entry index discontinuity"));
        }
        let redaction = Redaction::decode(payload)?;
        if redaction.encode()? != payload {
            return Err(TombstoneError::Corrupt("noncanonical redaction payload"));
        }
        validate_next(&mut versions, pins, &redaction, payload, hasher)?;
        let preimage = entry_preimage(index, &previous_digest, payload)?;
        let digest = hash_or_unavailable(hasher, pins.native_hash, &preimage)?;
        let pin = TombstonePin {
            entry_count: index
                .checked_add(1)
                .ok_or(TombstoneError::Corrupt("entry count overflow"))?,
            end: u64::try_from(position)
                .map_err(|_| TombstoneError::Corrupt("entry end does not fit"))?,
            digest: TypedId {
                alg: pins.native_hash,
                digest: digest.clone(),
            },
        };
        previous_digest = digest;
        entries.push(ReplayedTombstone {
            index,
            payload: payload.to_vec(),
            redaction,
            pin,
        });
        if position <= frame_start {
            return Err(TombstoneError::Corrupt("frame parser did not advance"));
        }
    }
    let tip = entries
        .last()
        .map(|entry| entry.pin.clone())
        .unwrap_or(empty);
    if tip != pins.tip {
        return Err(TombstoneError::PinMismatch);
    }
    Ok(TombstoneReplay {
        pins: pins.clone(),
        entries,
        versions,
    })
}

fn validate_candidate(
    replay: &TombstoneReplay,
    payload: &[u8],
    hasher: &dyn NativeHasher,
) -> Result<Redaction, TombstoneError> {
    if payload.is_empty() || payload.len() > MAX_RECORD_BYTES {
        return Err(TombstoneError::InvalidInput("redaction payload length"));
    }
    let redaction = Redaction::decode(payload)?;
    if redaction.encode()? != payload {
        return Err(TombstoneError::InvalidInput(
            "noncanonical redaction payload",
        ));
    }
    let mut versions = replay.versions.clone();
    validate_next(&mut versions, &replay.pins, &redaction, payload, hasher)?;
    Ok(redaction)
}

fn pin_after_append(
    replay: &TombstoneReplay,
    payload: &[u8],
    end: u64,
    hasher: &dyn NativeHasher,
) -> Result<TombstonePin, TombstoneError> {
    let index = replay.pin().entry_count;
    let preimage = entry_preimage(index, &replay.pin().digest.digest, payload)?;
    let digest = hash_or_unavailable(hasher, replay.pins.native_hash, &preimage)?;
    Ok(TombstonePin {
        entry_count: index
            .checked_add(1)
            .ok_or(TombstoneError::InvalidInput("entry count overflow"))?,
        end,
        digest: TypedId {
            alg: replay.pins.native_hash,
            digest,
        },
    })
}

fn frame_suffix(bytes: &[u8], start: usize) -> Result<Vec<(u64, Vec<u8>)>, TombstoneError> {
    if start > bytes.len() {
        return Err(TombstoneError::Corrupt("pin end beyond log"));
    }
    let mut out = Vec::new();
    let mut position = start;
    while position < bytes.len() {
        let (index, payload, _) = parse_frame(bytes, &mut position)?;
        out.push((index, payload.to_vec()));
    }
    Ok(out)
}

/// Proof-shaped handle for a tombstone entry whose compare-published image was
/// verified and whose parent directory completed synchronization.
///
/// The fields are private so only [`TombstoneStore::append`] can create this
/// value after the durability boundary. The physical-disposal task can require
/// this handle before unlink; a caller cannot manufacture one from a pathname,
/// a pin or a publication receipt alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncedTombstone {
    redaction: Redaction,
    payload_id: TypedId,
    entry_index: u64,
    pin: TombstonePin,
}

impl SyncedTombstone {
    fn new(
        redaction: &Redaction,
        payload_id: TypedId,
        entry_index: u64,
        pin: TombstonePin,
    ) -> Self {
        Self {
            redaction: redaction.clone(),
            payload_id,
            entry_index,
            pin,
        }
    }

    /// Exact decoded redaction whose synchronization completed.
    pub fn redaction(&self) -> &Redaction {
        &self.redaction
    }

    /// Typed digest of the exact canonical synchronized payload.
    pub fn payload_id(&self) -> &TypedId {
        &self.payload_id
    }

    /// Tombstoned object.
    pub fn object(&self) -> &TypedId {
        &self.redaction.original
    }

    /// Tombstone generation.
    pub fn generation(&self) -> u64 {
        self.redaction.generation
    }

    /// Phase of the synchronized redaction record.
    pub fn phase(&self) -> u64 {
        self.redaction.phase
    }

    /// Observed journal cut carried by the synchronized record.
    pub fn observed_cut(&self) -> u64 {
        self.redaction.observed_cut
    }

    /// Zero-based entry index in the regional tombstone log.
    pub const fn entry_index(&self) -> u64 {
        self.entry_index
    }

    /// Log pin whose synchronization completed before this handle existed.
    pub fn pin(&self) -> &TombstonePin {
        &self.pin
    }

    /// Anti-resurrection fence represented by this synchronized tombstone.
    pub fn fence(&self) -> RedactionFence {
        RedactionFence {
            object: self.redaction.original.clone(),
            tombstone_generation: self.redaction.generation,
        }
    }
}

/// Report for a durable tombstone append or exact idempotent retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TombstoneAppendReport {
    /// Whether this call published new bytes; false for exact retry completion or a duplicate.
    pub published: bool,
    /// Publication receipt when a publication occurred.
    pub publication: Option<PublishReceipt>,
    /// Entry index of the appended or already present payload.
    pub entry_index: u64,
    /// Current log pin after the synchronized entry.
    pub pin: TombstonePin,
    /// Proof-shaped synchronized tombstone suitable for a later unlink fence.
    pub synced: SyncedTombstone,
}

/// Durable compare-published tombstone log.
#[derive(Debug)]
pub struct TombstoneStore<S> {
    storage: S,
    path: StoragePath,
    native_hash: HashAlg,
}

impl<S: StorageFs> TombstoneStore<S> {
    /// Creates a store over an existing adapter. The path must not be the root.
    pub fn new(
        storage: S,
        path: StoragePath,
        native_hash: HashAlg,
    ) -> Result<Self, TombstoneError> {
        if path.is_root() {
            return Err(TombstoneError::InvalidInput("tombstone path is root"));
        }
        Ok(Self {
            storage,
            path,
            native_hash,
        })
    }

    /// Borrows the underlying storage adapter.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows the underlying storage adapter.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    fn parent(&self) -> StoragePath {
        self.path.parent()
    }

    fn read_exact_optional(&mut self) -> Result<Option<Vec<u8>>, TombstoneError> {
        use pqvcs_server_foundation::storage::{
            read_bounded_object, BoundedReadError, BoundedReadOptions, OutOfRangePolicy,
        };
        let mut options = BoundedReadOptions::new(65_536, Some(MAX_TOMBSTONE_LOG_BYTES));
        options.clamp_to_adapter_max = true;
        options.stop_on_short_read = true;
        options.out_of_range = OutOfRangePolicy::EofAlways;
        match read_bounded_object(&mut self.storage, &self.path, options) {
            Ok(output) => Ok(Some(output.bytes)),
            Err(BoundedReadError::NotFoundAtStart) => Ok(None),
            Err(BoundedReadError::NotFoundMidRead) => {
                Err(TombstoneError::Storage(StorageFailure::NotFound))
            }
            Err(BoundedReadError::ZeroReadBound) => {
                Err(TombstoneError::InvalidInput("zero storage read bound"))
            }
            Err(BoundedReadError::SizeLimitExceeded { .. }) => {
                Err(TombstoneError::Corrupt("tombstone log bound exceeded"))
            }
            Err(BoundedReadError::ProtocolCountViolation { .. }) => {
                Err(TombstoneError::Corrupt("storage read count exceeds buffer"))
            }
            Err(BoundedReadError::OffsetOverflow { .. }) => {
                Err(TombstoneError::Corrupt("storage offset overflow"))
            }
            Err(BoundedReadError::Storage(failure)) => Err(TombstoneError::Storage(failure)),
        }
    }

    fn read_exact(&mut self) -> Result<Vec<u8>, TombstoneError> {
        self.read_exact_optional()?
            .ok_or(TombstoneError::MissingFeed)
    }

    fn verify_exact(&mut self, expected: &[u8]) -> Result<(), TombstoneError> {
        let actual = self.read_exact()?;
        if actual == expected {
            Ok(())
        } else {
            Err(TombstoneError::Corrupt(
                "post-write tombstone verification failed",
            ))
        }
    }

    fn sync_parent(&mut self) -> Result<(), TombstoneError> {
        self.storage
            .sync_dir(&self.parent())
            .map_err(TombstoneError::Storage)
    }

    /// Initializes the empty durable log and returns its externally pinnable tip.
    ///
    /// If the file already exists it must be exactly the header for this hash
    /// algorithm; any other content is left untouched and reported as a conflict.
    /// Exact retry after a crash completes the directory synchronization.
    pub fn initialize(
        &mut self,
        hasher: &dyn NativeHasher,
    ) -> Result<TombstonePin, TombstoneError> {
        let header = log_header(self.native_hash);
        let pin = TombstonePin::empty(hasher, self.native_hash)?;
        match self.read_exact_optional()? {
            None => {
                self.storage
                    .publish(&self.path, &header, PublishMode::NoReplace)
                    .map_err(publication_error)?;
                self.verify_exact(&header)?;
                self.sync_parent()?;
                Ok(pin)
            }
            Some(existing) if existing == header => {
                self.sync_parent()?;
                Ok(pin)
            }
            Some(_) => Err(TombstoneError::PublicationConflict(
                StorageFailure::AlreadyExists,
            )),
        }
    }

    /// Replays the complete log before object access, requiring the exact independent pin.
    pub fn replay_pinned(
        &mut self,
        pins: &TombstoneReplayPins,
        hasher: &dyn NativeHasher,
    ) -> Result<TombstoneReplay, TombstoneError> {
        if pins.native_hash != self.native_hash {
            return Err(TombstoneError::InvalidInput("native hash pin mismatch"));
        }
        if !region_ok(&pins.region) {
            return Err(TombstoneError::InvalidInput("region pin shape"));
        }
        if pins.tip.digest.alg != self.native_hash
            || pins.tip.digest.digest.len() != self.native_hash.width()
        {
            return Err(TombstoneError::InvalidInput(
                "tip digest width or algorithm",
            ));
        }
        let bytes = self.read_exact()?;
        decode_log(&bytes, pins, hasher)
    }

    /// Appends one canonical redaction record and synchronizes it before returning.
    ///
    /// No unlink or object-byte operation may use the tombstone until this method
    /// succeeds. If publication succeeds but synchronization fails or the process
    /// crashes, exact retry of the same payload recognizes the advanced immutable
    /// image, verifies it and completes synchronization. A conflicting advanced
    /// image is never overwritten.
    pub fn append(
        &mut self,
        pins: &TombstoneReplayPins,
        payload: &[u8],
        hasher: &dyn NativeHasher,
    ) -> Result<TombstoneAppendReport, TombstoneError> {
        if pins.native_hash != self.native_hash {
            return Err(TombstoneError::InvalidInput("native hash pin mismatch"));
        }
        if !region_ok(&pins.region) {
            return Err(TombstoneError::InvalidInput("region pin shape"));
        }
        let metadata = self
            .storage
            .stat(&self.path)
            .map_err(TombstoneError::Storage)?;
        let bytes = self.read_exact()?;
        let (base_bytes, replay, preexisting_candidate) = match decode_log(&bytes, pins, hasher) {
            Ok(replay) => (bytes.clone(), replay, false),
            Err(TombstoneError::PinMismatch) => {
                let prefix_end = usize::try_from(pins.tip.end)
                    .map_err(|_| TombstoneError::InvalidInput("pin end does not fit"))?;
                if prefix_end >= bytes.len() {
                    return Err(TombstoneError::PinMismatch);
                }
                let prefix = bytes.get(..prefix_end).ok_or(TombstoneError::PinMismatch)?;
                let replay = decode_log(prefix, pins, hasher)?;
                let suffix = frame_suffix(&bytes, prefix_end)?;
                if suffix.len() != 1 {
                    return Err(TombstoneError::PinMismatch);
                }
                let Some((index, suffix_payload)) = suffix.first() else {
                    return Err(TombstoneError::PinMismatch);
                };
                if *index != pins.tip.entry_count || suffix_payload.as_slice() != payload {
                    return Err(TombstoneError::PublicationConflict(
                        StorageFailure::Corrupted,
                    ));
                }
                (bytes.clone(), replay, true)
            }
            Err(error) => return Err(error),
        };

        if let Some(index) = replay.contains_payload(payload) {
            self.sync_parent()?;
            let redaction = Redaction::decode(payload)?;
            let payload_id = TypedId {
                alg: self.native_hash,
                digest: digest_payload(hasher, self.native_hash, payload)?,
            };
            return Ok(TombstoneAppendReport {
                published: false,
                publication: None,
                entry_index: index,
                pin: replay.pin().clone(),
                synced: SyncedTombstone::new(&redaction, payload_id, index, replay.pin().clone()),
            });
        }

        let redaction = validate_candidate(&replay, payload, hasher)?;
        let index = replay.pin().entry_count;
        let frame = frame_encode(index, payload)?;
        let mut image = base_bytes.clone();
        if !preexisting_candidate {
            image.extend_from_slice(&frame);
        }
        if image.len() > MAX_TOMBSTONE_LOG_BYTES {
            return Err(TombstoneError::InvalidInput("tombstone log image bound"));
        }
        let end = u64::try_from(image.len())
            .map_err(|_| TombstoneError::InvalidInput("tombstone log length does not fit"))?;
        let pin = pin_after_append(&replay, payload, end, hasher)?;

        let publication = if preexisting_candidate {
            if bytes != image {
                return Err(TombstoneError::PublicationConflict(
                    StorageFailure::Corrupted,
                ));
            }
            None
        } else {
            let receipt = self
                .storage
                .publish(
                    &self.path,
                    &image,
                    PublishMode::ReplaceExpected {
                        generation: metadata.generation,
                        fence: metadata.fence,
                    },
                )
                .map_err(publication_error)?;
            Some(receipt)
        };
        self.verify_exact(&image)?;
        self.sync_parent()?;
        let payload_id = TypedId {
            alg: self.native_hash,
            digest: digest_payload(hasher, self.native_hash, payload)?,
        };
        Ok(TombstoneAppendReport {
            published: publication.is_some(),
            publication,
            entry_index: index,
            pin: pin.clone(),
            synced: SyncedTombstone::new(&redaction, payload_id, index, pin),
        })
    }
}
