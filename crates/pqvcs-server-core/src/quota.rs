//! Quota reservation and physical byte accounting for admitted write work.
//!
//! This module implements the M4 task-3.13 seam only: it derives and durably
//! reserves the physical cost of one proposed group *before* any CAS staging or
//! object promotion is started. It does not stage objects, install a group,
//! advance an HWM, or decide that a candidate is otherwise valid. The caller
//! must reserve first, perform the separately authorized work, and then call
//! [`QuotaLedger::commit`] only after that complete work is durable, or
//! [`QuotaLedger::abort`] after the unpublished work is verifiably abandoned.
//!
//! The ledger is append-only because [`StorageFs`] deliberately has no delete
//! primitive. Completion therefore keeps unverified staging and retained bytes
//! charged, including when work is aborted. No deletion credit is represented
//! anywhere in this module.
//!
//! Dedup is conservative and exact: `reuse` is the ordered intersection of the
//! declared object closure with retention facts explicitly marked both
//! same-region-verified and same-scope-authorized. Every other closure object
//! is `new`. A closure object without an encoded-length measurement makes the
//! accounting unknown and admission refuses closed instead of inferring size.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::digest;

use crate::error::{BackendError, BackendErrorKind, StorageFailure};
use crate::id::hex_lower;
use crate::rec_codec::{put_b, put_id, put_n, put_u64, Reader, TypedId, MAX_LIST_ITEMS};
use crate::storage::{StorageFs, StoragePath};

/// Maximum number of immutable quota-ledger events recovered or appended.
///
/// This is a local bounded-history implementation limit. It is independent of
/// the 65,536-event journal horizon, but uses the same order of magnitude so a
/// reservation ledger cannot grow without bound.
pub const MAX_LEDGER_EVENTS: u64 = 65_536;

/// Maximum encoded bytes of one immutable quota-ledger event.
///
/// The bound fits the default [`crate::storage::BoundedStorageFs`] object cap
/// while still allowing a full 65,536-item SHA-512 closure measurement and
/// retention list. Larger structured groups must be split before admission by
/// their own type-specific limits.
pub const MAX_LEDGER_EVENT_BYTES: usize = 16_777_216;
const LEDGER_HEAD_BYTES: u64 = 48;

/// Maximum combined encoded charge bytes held for active reservations.
/// Decoded vectors have a bounded expansion relative to this input size.
pub const MAX_ACTIVE_LEDGER_BYTES: u64 = 67_108_864;

/// Universal encoded-object ceiling from Requirement 2.7 (256 MiB).
pub const MAX_ENCODED_OBJECT_BYTES: u64 = 268_435_456;

/// Read chunk used when re-reading a ledger event for exact retry or recovery.
pub const LEDGER_READ_CHUNK_BYTES: usize = 65_536;

const LEDGER_MAGIC: &[u8] = b"PQVCSQL2";
const LEDGER_HEAD_MAGIC: &[u8] = b"PQVCSQH1";
const LEDGER_CHECKSUM_BYTES: usize = 32;
const EVENT_RESERVE: u64 = 1;
const EVENT_COMMIT: u64 = 2;
const EVENT_ABORT: u64 = 3;
const REGION_MIN_BYTES: usize = 2;
const REGION_MAX_BYTES: usize = 32;

fn internal_backend() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::ProtocolViolation))
}

fn checked_add_u64(left: u64, right: u64) -> Result<u64, QuotaError> {
    left.checked_add(right)
        .ok_or(QuotaError::AccountingOverflow)
}

fn checked_add_usize(left: usize, right: usize) -> Result<usize, QuotaError> {
    left.checked_add(right)
        .ok_or(QuotaError::AccountingOverflow)
}

fn reserve_has_terminal_capacity(next_sequence: u64, active_reservations: u64) -> bool {
    active_reservations
        .checked_add(2)
        .and_then(|needed| next_sequence.checked_add(needed))
        .is_some_and(|end| end <= MAX_LEDGER_EVENTS)
}

fn active_charge_bytes_allowed(current: u64, additional: u64) -> bool {
    current
        .checked_add(additional)
        .is_some_and(|total| total <= MAX_ACTIVE_LEDGER_BYTES)
}

fn valid_region(region: &[u8]) -> bool {
    (REGION_MIN_BYTES..=REGION_MAX_BYTES).contains(&region.len())
        && region
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn validate_typed_id(id: &TypedId) -> Result<(), QuotaError> {
    if id.digest.len() == id.alg.width() {
        Ok(())
    } else {
        Err(QuotaError::MalformedInput("typed ID digest width"))
    }
}

fn encoded_id(id: &TypedId) -> Result<Vec<u8>, QuotaError> {
    validate_typed_id(id)?;
    let mut out = Vec::new();
    put_id(&mut out, id).map_err(|_| QuotaError::Internal)?;
    Ok(out)
}

fn validate_sorted_ids(ids: &[TypedId], what: &'static str) -> Result<(), QuotaError> {
    if ids.len() > MAX_LIST_ITEMS {
        return Err(QuotaError::MalformedInput(what));
    }
    let mut previous: Option<Vec<u8>> = None;
    for id in ids {
        let encoded = encoded_id(id)?;
        if previous.as_ref().is_some_and(|prior| *prior >= encoded) {
            return Err(QuotaError::MalformedInput(what));
        }
        previous = Some(encoded);
    }
    Ok(())
}

fn ledger_dir_path() -> Result<StoragePath, QuotaError> {
    StoragePath::parse(b"quota/ledger").map_err(|_| QuotaError::Internal)
}

fn event_path(sequence: u64) -> Result<StoragePath, QuotaError> {
    let text = format!("quota/ledger/{sequence:016x}");
    StoragePath::parse(text.as_bytes()).map_err(|_| QuotaError::Internal)
}

fn ledger_head_path() -> Result<StoragePath, QuotaError> {
    StoragePath::parse(b"quota/ledger-head").map_err(|_| QuotaError::Internal)
}

fn encode_ledger_head(next_sequence: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(LEDGER_HEAD_MAGIC);
    put_u64(&mut bytes, next_sequence);
    let checksum = digest::digest(&digest::SHA256, &bytes);
    bytes.extend_from_slice(checksum.as_ref());
    bytes
}

fn decode_ledger_head(bytes: &[u8]) -> Result<u64, QuotaError> {
    let expected_len = LEDGER_HEAD_MAGIC
        .len()
        .checked_add(8)
        .and_then(|length| length.checked_add(LEDGER_CHECKSUM_BYTES))
        .ok_or(QuotaError::LedgerCorrupted("ledger head length"))?;
    if bytes.len() != expected_len {
        return Err(QuotaError::LedgerCorrupted("ledger head length"));
    }
    let body_len = bytes
        .len()
        .checked_sub(LEDGER_CHECKSUM_BYTES)
        .ok_or(QuotaError::LedgerCorrupted("ledger head length"))?;
    let (body, checksum) = bytes.split_at(body_len);
    let expected = digest::digest(&digest::SHA256, body);
    if !constant_time_eq(expected.as_ref(), checksum) {
        return Err(QuotaError::LedgerCorrupted("ledger head checksum"));
    }
    let mut reader = Reader::new(body);
    reader
        .tag(LEDGER_HEAD_MAGIC)
        .map_err(|_| QuotaError::LedgerCorrupted("ledger head magic"))?;
    let next = reader
        .u64()
        .map_err(|_| QuotaError::LedgerCorrupted("ledger head sequence"))?;
    reader
        .finish()
        .map_err(|_| QuotaError::LedgerCorrupted("ledger head trailing bytes"))?;
    if next > MAX_LEDGER_EVENTS {
        return Err(QuotaError::LedgerCorrupted("ledger head out of range"));
    }
    Ok(next)
}

fn write_ledger_head<S: StorageFs>(
    storage: &mut S,
    prior: Option<u64>,
    next: u64,
) -> Result<(), QuotaError> {
    let path = ledger_head_path()?;
    let bytes = encode_ledger_head(next);
    match prior {
        None => match storage.create_exclusive(&path, &bytes) {
            Ok(()) => {}
            Err(StorageFailure::AlreadyExists) => {
                if read_required_object(storage, &path)? != bytes {
                    return Err(QuotaError::LedgerCorrupted("ledger head conflict"));
                }
            }
            Err(failure) => return Err(QuotaError::Storage(failure)),
        },
        Some(current) => {
            let generation = current
                .checked_sub(1)
                .ok_or(QuotaError::LedgerCorrupted("ledger head generation"))?;
            storage.publish(
                &path,
                &bytes,
                crate::storage::PublishMode::ReplaceExpected {
                    generation,
                    fence: crate::storage::FenceToken::new(generation),
                },
            )?;
        }
    }
    storage.sync_dir(&StoragePath::parse(b"quota").map_err(|_| QuotaError::Internal)?)?;
    Ok(())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (left, right)| difference | (left ^ right))
            == 0
}

/// A 16-byte idempotent reservation identifier supplied by the admission layer.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReservationId([u8; 16]);

impl ReservationId {
    /// Length in bytes.
    pub const LEN: usize = 16;

    /// Wraps exactly sixteen bytes.
    pub const fn from_array(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Builds a deterministic test or allocator identifier from `value`.
    ///
    /// The high eight bytes are zero and the low eight bytes are big-endian.
    /// This is only an identifier construction helper; uniqueness remains the
    /// caller's responsibility.
    pub const fn from_u64(value: u64) -> Self {
        Self([
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            (value >> 56) as u8,
            (value >> 48) as u8,
            (value >> 40) as u8,
            (value >> 32) as u8,
            (value >> 24) as u8,
            (value >> 16) as u8,
            (value >> 8) as u8,
            value as u8,
        ])
    }

    /// Borrows the identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Lowercase hexadecimal representation.
    pub fn hex(self) -> String {
        hex_lower(&self.0)
    }
}

impl fmt::Debug for ReservationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReservationId({})", self.hex())
    }
}

impl fmt::Display for ReservationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

/// The admission scope used for all quota dimensions.
///
/// `org` is the exact opaque 16-byte organization binding supplied by the
/// enrollment/admission layer. This module does not infer an organization for a
/// human principal or accept a cleartext slug. Region syntax matches the M4
/// genesis region convention `[a-z0-9-]{2,32}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaScope {
    domain: [u8; 16],
    org: [u8; 16],
    account: [u8; 16],
    region: Vec<u8>,
}

impl QuotaScope {
    /// Constructs a validated quota scope.
    pub fn new(
        domain: [u8; 16],
        org: [u8; 16],
        account: [u8; 16],
        region: impl Into<Vec<u8>>,
    ) -> Result<Self, QuotaError> {
        let region = region.into();
        if !valid_region(&region) {
            return Err(QuotaError::MalformedInput("region tag"));
        }
        Ok(Self {
            domain,
            org,
            account,
            region,
        })
    }

    /// Authority domain bytes.
    pub const fn domain(&self) -> [u8; 16] {
        self.domain
    }

    /// Organization bytes.
    pub const fn org(&self) -> [u8; 16] {
        self.org
    }

    /// Delegating account bytes.
    pub const fn account(&self) -> [u8; 16] {
        self.account
    }

    /// Region bytes.
    pub fn region(&self) -> &[u8] {
        &self.region
    }
}

/// Exact encoded length of one object in the declared closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasObjectMeasurement {
    /// Canonical typed object identifier.
    pub object: TypedId,
    /// Exact encoded byte length after canonicalization, not compressed size.
    pub encoded_len: u64,
}

/// Caller-supplied retention fact for one closure object.
///
/// Setting either boolean is an assertion by the sans-I/O caller that the
/// corresponding proof has already been verified. The ledger does not infer
/// existence, region equality or authorization; if either is false or absent,
/// the object is charged as new.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionVerification {
    /// Canonical typed object identifier.
    pub object: TypedId,
    /// Existence in the same region has been verified against durable state.
    pub verified_same_region: bool,
    /// Reuse in this scope is authorized by policy/delegation.
    pub authorized_same_scope: bool,
}

/// Physical retained-byte components that are independent of new CAS objects.
///
/// Every field is an exact encoded or explicitly configured worst-case length
/// in bytes. In particular, `copy_bytes` is the sum for all additional copies,
/// `backup_bytes` is the backup reserve, and `allocator_block_bytes`,
/// `metadata_wal_slack_bytes` and `recovery_working_bytes` carry the physical
/// amplification and failure reserve required by RC-07. Zero means that the
/// admitted group has no such component, not that the cost was ignored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetainedBytes {
    /// Projection-bundle container and package-list bytes.
    pub pb_container_package_bytes: u64,
    /// Native journal-frame bytes.
    pub journal_frame_bytes: u64,
    /// Journal-only sidecar bytes.
    pub sidecar_bytes: u64,
    /// Decision-tuple preimage bytes.
    pub decision_tuple_bytes: u64,
    /// Time-material preimage bytes.
    pub time_material_bytes: u64,
    /// Closure-preimage bytes.
    pub closure_preimage_bytes: u64,
    /// Receipt and seal bytes.
    pub receipt_seal_bytes: u64,
    /// Descriptor bytes.
    pub descriptor_bytes: u64,
    /// Signed deny, monitor ticket and acknowledgement reserve bytes.
    pub deny_ticket_ack_bytes: u64,
    /// Authenticated index, tile and checkpoint bytes.
    pub index_tile_checkpoint_bytes: u64,
    /// Regional tombstone bytes.
    pub tombstone_bytes: u64,
    /// Every configured additional retained copy.
    pub copy_bytes: u64,
    /// Backup bytes.
    pub backup_bytes: u64,
    /// Allocated-block amplification over logical bytes.
    pub allocator_block_bytes: u64,
    /// Metadata, write-ahead-log and slack reserve bytes.
    pub metadata_wal_slack_bytes: u64,
    /// Working space required for recovery.
    pub recovery_working_bytes: u64,
}

impl RetainedBytes {
    /// Checked sum of all retained components.
    pub fn total(&self) -> Result<u64, QuotaError> {
        let fields = [
            self.pb_container_package_bytes,
            self.journal_frame_bytes,
            self.sidecar_bytes,
            self.decision_tuple_bytes,
            self.time_material_bytes,
            self.closure_preimage_bytes,
            self.receipt_seal_bytes,
            self.descriptor_bytes,
            self.deny_ticket_ack_bytes,
            self.index_tile_checkpoint_bytes,
            self.tombstone_bytes,
            self.copy_bytes,
            self.backup_bytes,
            self.allocator_block_bytes,
            self.metadata_wal_slack_bytes,
            self.recovery_working_bytes,
        ];
        fields
            .iter()
            .try_fold(0u64, |total, value| total.checked_add(*value))
            .ok_or(QuotaError::AccountingOverflow)
    }
}

/// Independent proof-input/output work charge.
///
/// These counters are deliberately separate from ingress bytes and physical
/// retention. They are incurred as work even when objects are reused, are never
/// refunded by abort, and are persisted with the reservation so restart
/// reconciliation does not lose them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProofIoCharge {
    /// Bytes decoded while opening proof inputs, counting each occurrence.
    pub decoded_bytes: u64,
    /// Number of referenced expansions performed, counting repeats each time.
    pub expansion_count: u64,
    /// Cumulative expanded path/tree bytes.
    pub expanded_bytes: u64,
    /// Number of signature checks performed or worst-case reserved.
    pub signature_checks: u64,
    /// Number of path checks performed or worst-case reserved.
    pub path_checks: u64,
    /// Authorized outbound proof bytes.
    pub outbound_bytes: u64,
}

/// Complete pre-staging charge input for one proposed group.
///
/// `closure_objects` and `object_measurements` must both be sorted by canonical
/// encoded object ID and unique. Accepted measurements exactly cover the
/// closure; a missing measurement is [`QuotaError::IncompleteClosure`] and an
/// extra measurement is [`QuotaError::UnusedClosureInput`]. Retention facts may
/// name objects outside the closure and are simply outside the exact
/// intersection. `encoded_work_bytes` and `operation_count` are incurred for
/// every request, including duplicate/reused objects, and are never refunded
/// by abort.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupCharge {
    /// Actual canonical ingress/work bytes, including grant, operations,
    /// detached signatures and closure content, not compressed transport size.
    pub encoded_work_bytes: u64,
    /// Bounded operation/check count associated with the request.
    pub operation_count: u64,
    /// Independent proof-input/output work.
    pub proof_io: ProofIoCharge,
    /// Worst simultaneous staged bytes before publication or abort.
    pub staged_peak_bytes: u64,
    /// Complete declared object closure, sorted by encoded ID.
    pub closure_objects: Vec<TypedId>,
    /// Exact encoded lengths for every closure object, sorted by encoded ID.
    pub object_measurements: Vec<CasObjectMeasurement>,
    /// Verified and authorized same-scope retention facts, sorted by encoded ID.
    pub verified_retained: Vec<RetentionVerification>,
    /// Non-CAS retained physical components.
    pub retained: RetainedBytes,
}

/// One quota dimension at which limits are enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BudgetDimension {
    /// One request independent of accumulated usage.
    Request,
    /// Whole authority domain; also constrains many-account floods.
    Domain,
    /// Delegating organization.
    Org,
    /// Delegating account.
    Account,
    /// Region.
    Region,
}

impl BudgetDimension {
    /// Stable machine-readable dimension name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Domain => "domain",
            Self::Org => "org",
            Self::Account => "account",
            Self::Region => "region",
        }
    }
}

/// One accounted resource kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuotaResource {
    /// Canonical ingress/work bytes.
    EncodedWorkBytes,
    /// Operation/check count.
    OperationCount,
    /// Proof bytes decoded.
    ProofDecodedBytes,
    /// Proof expansion count.
    ProofExpansionCount,
    /// Cumulative expanded proof bytes.
    ProofExpandedBytes,
    /// Proof signature-check count.
    ProofSignatureChecks,
    /// Proof path-check count.
    ProofPathChecks,
    /// Authorized outbound proof bytes.
    ProofOutboundBytes,
    /// Outstanding reservation concurrency.
    ActiveReservations,
    /// Outstanding staged-byte peak.
    StagedBytes,
    /// Reserved or committed retained bytes, excluding immutable ledger metadata.
    RetainedBytes,
    /// Backup component of retained bytes.
    BackupBytes,
    /// Total physical bytes, including staging and immutable ledger metadata.
    PhysicalBytes,
}

impl QuotaResource {
    /// Stable machine-readable resource name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::EncodedWorkBytes => "encoded_work_bytes",
            Self::OperationCount => "operation_count",
            Self::ProofDecodedBytes => "proof_decoded_bytes",
            Self::ProofExpansionCount => "proof_expansion_count",
            Self::ProofExpandedBytes => "proof_expanded_bytes",
            Self::ProofSignatureChecks => "proof_signature_checks",
            Self::ProofPathChecks => "proof_path_checks",
            Self::ProofOutboundBytes => "proof_outbound_bytes",
            Self::ActiveReservations => "active_reservations",
            Self::StagedBytes => "staged_bytes",
            Self::RetainedBytes => "retained_bytes",
            Self::BackupBytes => "backup_bytes",
            Self::PhysicalBytes => "physical_bytes",
        }
    }
}

/// Adapter-facing denial classification for an over-cap reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuotaDenial {
    /// Aggregate quota is exhausted; an adapter may expose this as stable `429`
    /// with its own retry metadata.
    RetryableQuota,
    /// The request on an otherwise empty dimension cannot fit; an adapter may
    /// expose this as hard per-request `413`.
    HardRequestLimit,
}

/// Byte/count ceilings for one quota dimension.
///
/// There is intentionally no implicit default. Every dimension is configured
/// explicitly; zero is a valid hard refusal cap, not missing configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteLimits {
    /// Maximum cumulative ingress/work bytes.
    pub max_encoded_work_bytes: u64,
    /// Maximum cumulative operation/check count.
    pub max_operations: u64,
    /// Maximum proof bytes decoded.
    pub max_proof_decoded_bytes: u64,
    /// Maximum proof expansion count.
    pub max_proof_expansions: u64,
    /// Maximum cumulative expanded proof bytes.
    pub max_proof_expanded_bytes: u64,
    /// Maximum proof signature-check count.
    pub max_proof_signature_checks: u64,
    /// Maximum proof path-check count.
    pub max_proof_path_checks: u64,
    /// Maximum authorized outbound proof bytes.
    pub max_proof_outbound_bytes: u64,
    /// Maximum active reservation concurrency.
    pub max_active_reservations: u64,
    /// Maximum outstanding staged bytes.
    pub max_staged_bytes: u64,
    /// Maximum active-plus-committed retained bytes.
    pub max_retained_bytes: u64,
    /// Maximum backup bytes, independently capped even though included in retained bytes.
    pub max_backup_bytes: u64,
    /// Maximum physical bytes including staging and immutable ledger metadata.
    pub max_physical_bytes: u64,
}

/// Complete explicit per-request and domain/org/account/region limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaLimits {
    /// Per-request ceilings enforced before any aggregate usage is consulted.
    pub per_request: ByteLimits,
    /// Domain-wide ceilings.
    pub domain: ByteLimits,
    /// Per-organization ceilings.
    pub org: ByteLimits,
    /// Per-account ceilings.
    pub account: ByteLimits,
    /// Per-region ceilings.
    pub region: ByteLimits,
}

/// Exact resource exhaustion facts at the first failing dimension/resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetExceeded {
    /// First failing dimension in deterministic request/domain/org/account/region order.
    pub dimension: BudgetDimension,
    /// First failing resource in deterministic resource order.
    pub resource: QuotaResource,
    /// Configured limit.
    pub limit: u64,
    /// Usage already charged in that dimension before this reservation.
    pub current: u64,
    /// Additional usage requested by this reservation.
    pub additional: u64,
    /// Projected usage, saturated to `u64::MAX` if the exact sum overflowed.
    pub projected: u64,
    /// Retryable-quota versus hard-per-request classification.
    pub denial: QuotaDenial,
}

impl BudgetExceeded {
    fn new(
        dimension: BudgetDimension,
        resource: QuotaResource,
        limit: u64,
        current: u64,
        additional: u64,
    ) -> Self {
        let projected = current.saturating_add(additional);
        let denial = if additional > limit {
            QuotaDenial::HardRequestLimit
        } else {
            QuotaDenial::RetryableQuota
        };
        Self {
            dimension,
            resource,
            limit,
            current,
            additional,
            projected,
            denial,
        }
    }
}

/// A quota ledger failure. Payload bytes are never carried in errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaError {
    /// Input is malformed or noncanonical; the static field names the invariant.
    MalformedInput(&'static str),
    /// A closure object has no exact encoded-length measurement.
    IncompleteClosure {
        /// First object whose accounting is unknown.
        object: TypedId,
    },
    /// A measurement names an object outside the declared closure.
    UnusedClosureInput {
        /// First unused object.
        object: TypedId,
    },
    /// One closure object exceeds the universal 256 MiB encoded-object ceiling.
    ObjectBytesExceeded {
        /// Object that exceeds the ceiling.
        object: TypedId,
        /// Announced encoded length.
        actual: u64,
        /// Universal ceiling.
        limit: u64,
    },
    /// A configured quota would be exceeded.
    BudgetExceeded(BudgetExceeded),
    /// The reservation identifier already exists with different content or state.
    ReservationConflict(ReservationId),
    /// No reservation exists for the supplied identifier.
    UnknownReservation(ReservationId),
    /// An exact retry reached an already terminal reservation and cannot be
    /// represented as a new active reservation.
    TerminalReservation(ReservationId),
    /// Durable ledger bytes are noncanonical, inconsistent or incomplete.
    LedgerCorrupted(&'static str),
    /// The bounded immutable event ledger is full.
    LedgerFull,
    /// Checked accounting arithmetic overflowed.
    AccountingOverflow,
    /// Storage failed or its exact preconditions were not met.
    Storage(StorageFailure),
    /// A core invariant was violated.
    Internal,
}

impl QuotaError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_QUOTA_MALFORMED_INPUT",
            Self::IncompleteClosure { .. } => "ERR_QUOTA_INCOMPLETE_CLOSURE",
            Self::UnusedClosureInput { .. } => "ERR_QUOTA_UNUSED_CLOSURE_INPUT",
            Self::ObjectBytesExceeded { .. } => "ERR_RESOURCE_LIMIT",
            Self::BudgetExceeded(_) => "ERR_RESOURCE_LIMIT",
            Self::ReservationConflict(_) => "ERR_QUOTA_RESERVATION_CONFLICT",
            Self::UnknownReservation(_) => "ERR_QUOTA_UNKNOWN_RESERVATION",
            Self::TerminalReservation(_) => "ERR_QUOTA_TERMINAL_RESERVATION",
            Self::LedgerCorrupted(_) => "ERR_QUOTA_LEDGER_CORRUPTED",
            Self::LedgerFull => "ERR_RESOURCE_LIMIT",
            Self::AccountingOverflow => "ERR_RESOURCE_LIMIT",
            Self::Storage(_) => "ERR_STORAGE",
            Self::Internal => "ERR_INTERNAL",
        }
    }
}

impl fmt::Display for QuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(what) => write!(f, "{}: {what}", self.code()),
            Self::IncompleteClosure { object } => {
                write!(
                    f,
                    "{}: closure object {object:?} has no length",
                    self.code()
                )
            }
            Self::UnusedClosureInput { object } => {
                write!(f, "{}: measurement outside closure {object:?}", self.code())
            }
            Self::ObjectBytesExceeded {
                object,
                actual,
                limit,
            } => write!(
                f,
                "{}: object {object:?} encoded length {actual} exceeds {limit}",
                self.code()
            ),
            Self::BudgetExceeded(exceeded) => write!(
                f,
                "{}: {} {} projected {} over {} ",
                self.code(),
                exceeded.dimension.code(),
                exceeded.resource.code(),
                exceeded.projected,
                exceeded.limit
            ),
            Self::ReservationConflict(id) => write!(f, "{}: {id}", self.code()),
            Self::UnknownReservation(id) => write!(f, "{}: {id}", self.code()),
            Self::TerminalReservation(id) => write!(f, "{}: {id}", self.code()),
            Self::LedgerCorrupted(what) => write!(f, "{}: {what}", self.code()),
            Self::LedgerFull => f.write_str(self.code()),
            Self::AccountingOverflow => f.write_str(self.code()),
            Self::Storage(failure) => write!(f, "{}: {failure}", self.code()),
            Self::Internal => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for QuotaError {}

impl From<StorageFailure> for QuotaError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

/// Exact ordered closure accounting derived before reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureAccounting {
    /// Ordered `closure - verifiedRetainedSameRegion` set.
    pub new_objects: Vec<TypedId>,
    /// Ordered `closure ∩ verifiedRetainedSameRegion` set.
    pub reused_objects: Vec<TypedId>,
    /// Sum of exact encoded lengths of `new_objects`.
    pub new_cas_bytes: u64,
    /// Sum of encoded lengths of reused objects. This is reported for work
    /// accounting evidence only; it is not charged as newly retained CAS.
    pub reused_cas_bytes: u64,
}

fn validate_measurements(measurements: &[CasObjectMeasurement]) -> Result<(), QuotaError> {
    if measurements.len() > MAX_LIST_ITEMS {
        return Err(QuotaError::MalformedInput("object measurement count"));
    }
    let mut previous: Option<Vec<u8>> = None;
    for measurement in measurements {
        if measurement.encoded_len > MAX_ENCODED_OBJECT_BYTES {
            return Err(QuotaError::ObjectBytesExceeded {
                object: measurement.object.clone(),
                actual: measurement.encoded_len,
                limit: MAX_ENCODED_OBJECT_BYTES,
            });
        }
        let encoded = encoded_id(&measurement.object)?;
        if previous.as_ref().is_some_and(|prior| *prior >= encoded) {
            return Err(QuotaError::MalformedInput("object measurement order"));
        }
        previous = Some(encoded);
    }
    Ok(())
}

fn validate_retention(facts: &[RetentionVerification]) -> Result<(), QuotaError> {
    if facts.len() > MAX_LIST_ITEMS {
        return Err(QuotaError::MalformedInput("retention fact count"));
    }
    let mut previous: Option<Vec<u8>> = None;
    for fact in facts {
        let encoded = encoded_id(&fact.object)?;
        if previous.as_ref().is_some_and(|prior| *prior >= encoded) {
            return Err(QuotaError::MalformedInput("retention fact order"));
        }
        previous = Some(encoded);
    }
    Ok(())
}

/// Derives exact ordered new/reuse sets and checked byte sums.
///
/// This pure function is exported so a caller can inspect the exact accounting
/// decision without opening or mutating a ledger. It performs no I/O.
pub fn derive_closure_accounting(charge: &GroupCharge) -> Result<ClosureAccounting, QuotaError> {
    validate_sorted_ids(&charge.closure_objects, "closure object order")?;
    validate_measurements(&charge.object_measurements)?;
    validate_retention(&charge.verified_retained)?;

    let mut closure_keys = BTreeSet::new();
    for object in &charge.closure_objects {
        closure_keys.insert(encoded_id(object)?);
    }

    let mut measurements = BTreeMap::new();
    for measurement in &charge.object_measurements {
        let key = encoded_id(&measurement.object)?;
        if !closure_keys.contains(&key) {
            return Err(QuotaError::UnusedClosureInput {
                object: measurement.object.clone(),
            });
        }
        measurements.insert(key, measurement);
    }

    let mut retention = BTreeMap::new();
    for fact in &charge.verified_retained {
        retention.insert(encoded_id(&fact.object)?, fact);
    }

    let mut new_objects = Vec::new();
    let mut reused_objects = Vec::new();
    let mut new_cas_bytes = 0u64;
    let mut reused_cas_bytes = 0u64;
    for object in &charge.closure_objects {
        let key = encoded_id(object)?;
        let Some(measurement) = measurements.get(&key) else {
            return Err(QuotaError::IncompleteClosure {
                object: object.clone(),
            });
        };
        let reuse = retention
            .get(&key)
            .is_some_and(|fact| fact.verified_same_region && fact.authorized_same_scope);
        if reuse {
            reused_objects.push(object.clone());
            reused_cas_bytes = checked_add_u64(reused_cas_bytes, measurement.encoded_len)?;
        } else {
            new_objects.push(object.clone());
            new_cas_bytes = checked_add_u64(new_cas_bytes, measurement.encoded_len)?;
        }
    }

    Ok(ClosureAccounting {
        new_objects,
        reused_objects,
        new_cas_bytes,
        reused_cas_bytes,
    })
}

/// Checked totals charged by one reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationTotals {
    /// Non-refundable canonical ingress/work bytes.
    pub encoded_work_bytes: u64,
    /// Non-refundable operation/check count.
    pub operation_count: u64,
    /// Non-refundable independent proof-input/output work.
    pub proof_io: ProofIoCharge,
    /// Active staged peak reserved until commit or abort.
    pub staged_peak_bytes: u64,
    /// New CAS plus all non-CAS retained components, excluding ledger metadata.
    pub retained_bytes: u64,
    /// Backup component included in `retained_bytes`.
    pub backup_bytes: u64,
    /// Immutable reserve plus terminal ledger metadata bytes reserved in advance.
    pub ledger_metadata_bytes: u64,
    /// Total active physical reserve: staged + retained + ledger metadata.
    pub physical_bytes: u64,
    /// Exact newly retained CAS bytes included in `retained_bytes`.
    pub new_cas_bytes: u64,
    /// Exact reused CAS bytes, never included in `retained_bytes`.
    pub reused_cas_bytes: u64,
}

fn totals(
    charge: &GroupCharge,
    closure: &ClosureAccounting,
    ledger_metadata_bytes: u64,
) -> Result<ReservationTotals, QuotaError> {
    let components = charge.retained.total()?;
    let retained_bytes = checked_add_u64(closure.new_cas_bytes, components)?;
    let staged_plus_retained = checked_add_u64(charge.staged_peak_bytes, retained_bytes)?;
    let physical_bytes = checked_add_u64(staged_plus_retained, ledger_metadata_bytes)?;
    Ok(ReservationTotals {
        encoded_work_bytes: charge.encoded_work_bytes,
        operation_count: charge.operation_count,
        proof_io: charge.proof_io,
        staged_peak_bytes: charge.staged_peak_bytes,
        retained_bytes,
        backup_bytes: charge.retained.backup_bytes,
        ledger_metadata_bytes,
        physical_bytes,
        new_cas_bytes: closure.new_cas_bytes,
        reused_cas_bytes: closure.reused_cas_bytes,
    })
}

/// A durable active reservation returned by [`QuotaLedger::reserve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    id: ReservationId,
    scope: QuotaScope,
    generation: u64,
    closure: ClosureAccounting,
    totals: ReservationTotals,
}

impl Reservation {
    /// Idempotent reservation identifier.
    pub const fn id(&self) -> ReservationId {
        self.id
    }

    /// Admission scope.
    pub const fn scope(&self) -> &QuotaScope {
        &self.scope
    }

    /// Durable generation supplied by the admission/fencing layer.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Exact ordered closure accounting.
    pub const fn closure(&self) -> &ClosureAccounting {
        &self.closure
    }

    /// Checked physical and work totals.
    pub const fn totals(&self) -> ReservationTotals {
        self.totals
    }
}

/// Lifecycle state of a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReservationStatus {
    /// Reserved but neither committed nor aborted.
    Active,
    /// Committed after the caller's complete work became durable.
    Committed,
    /// Aborted after unpublished work was verifiably abandoned.
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredReservation {
    id: ReservationId,
    scope: QuotaScope,
    generation: u64,
    charge: GroupCharge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReservationRecord {
    active_charge: Option<GroupCharge>,
    retry_fingerprint: [u8; 32],
    reserve_sequence: u64,
    active_encoded_bytes: u64,
    reservation: Reservation,
    status: ReservationStatus,
    terminal_generation: Option<u64>,
    terminal_residual_bytes: u64,
}

fn retry_fingerprint(stored: &StoredReservation) -> Result<[u8; 32], QuotaError> {
    let mut bytes = Vec::new();
    encode_stored(&mut bytes, stored)?;
    // Preserve exact retry semantics even for a mismatching declared closure.
    put_n(&mut bytes, stored.charge.closure_objects.len()).map_err(|_| QuotaError::Internal)?;
    for id in &stored.charge.closure_objects {
        put_id(&mut bytes, id).map_err(|_| QuotaError::Internal)?;
    }
    let checksum = digest::digest(&digest::SHA256, &bytes);
    let mut fingerprint = [0u8; 32];
    fingerprint.copy_from_slice(checksum.as_ref());
    Ok(fingerprint)
}

impl ReservationRecord {
    fn compact(&mut self) {
        self.active_charge = None;
        self.active_encoded_bytes = 0;
        self.reservation.closure.new_objects = Vec::new();
        self.reservation.closure.reused_objects = Vec::new();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LedgerEvent {
    Reserve {
        sequence: u64,
        stored: Box<StoredReservation>,
    },
    Commit {
        sequence: u64,
        id: ReservationId,
        generation: u64,
        residual_bytes: u64,
    },
    Abort {
        sequence: u64,
        id: ReservationId,
        generation: u64,
        residual_bytes: u64,
    },
}

impl LedgerEvent {
    const fn sequence(&self) -> u64 {
        match self {
            Self::Reserve { sequence, .. }
            | Self::Commit { sequence, .. }
            | Self::Abort { sequence, .. } => *sequence,
        }
    }
}

fn encode_retained(out: &mut Vec<u8>, retained: &RetainedBytes) {
    for value in [
        retained.pb_container_package_bytes,
        retained.journal_frame_bytes,
        retained.sidecar_bytes,
        retained.decision_tuple_bytes,
        retained.time_material_bytes,
        retained.closure_preimage_bytes,
        retained.receipt_seal_bytes,
        retained.descriptor_bytes,
        retained.deny_ticket_ack_bytes,
        retained.index_tile_checkpoint_bytes,
        retained.tombstone_bytes,
        retained.copy_bytes,
        retained.backup_bytes,
        retained.allocator_block_bytes,
        retained.metadata_wal_slack_bytes,
        retained.recovery_working_bytes,
    ] {
        put_u64(out, value);
    }
}

fn decode_retained(reader: &mut Reader<'_>) -> Result<RetainedBytes, QuotaError> {
    let mut u = || {
        reader
            .u64()
            .map_err(|_| QuotaError::LedgerCorrupted("truncated retained bytes"))
    };
    Ok(RetainedBytes {
        pb_container_package_bytes: u()?,
        journal_frame_bytes: u()?,
        sidecar_bytes: u()?,
        decision_tuple_bytes: u()?,
        time_material_bytes: u()?,
        closure_preimage_bytes: u()?,
        receipt_seal_bytes: u()?,
        descriptor_bytes: u()?,
        deny_ticket_ack_bytes: u()?,
        index_tile_checkpoint_bytes: u()?,
        tombstone_bytes: u()?,
        copy_bytes: u()?,
        backup_bytes: u()?,
        allocator_block_bytes: u()?,
        metadata_wal_slack_bytes: u()?,
        recovery_working_bytes: u()?,
    })
}

fn encode_stored(out: &mut Vec<u8>, stored: &StoredReservation) -> Result<(), QuotaError> {
    put_b(out, stored.id.as_bytes()).map_err(|_| QuotaError::Internal)?;
    put_b(out, &stored.scope.domain).map_err(|_| QuotaError::Internal)?;
    put_b(out, &stored.scope.org).map_err(|_| QuotaError::Internal)?;
    put_b(out, &stored.scope.account).map_err(|_| QuotaError::Internal)?;
    put_b(out, &stored.scope.region).map_err(|_| QuotaError::Internal)?;
    put_u64(out, stored.generation);
    put_u64(out, stored.charge.encoded_work_bytes);
    put_u64(out, stored.charge.operation_count);
    put_u64(out, stored.charge.proof_io.decoded_bytes);
    put_u64(out, stored.charge.proof_io.expansion_count);
    put_u64(out, stored.charge.proof_io.expanded_bytes);
    put_u64(out, stored.charge.proof_io.signature_checks);
    put_u64(out, stored.charge.proof_io.path_checks);
    put_u64(out, stored.charge.proof_io.outbound_bytes);
    put_u64(out, stored.charge.staged_peak_bytes);

    put_n(out, stored.charge.object_measurements.len()).map_err(|_| QuotaError::Internal)?;
    for measurement in &stored.charge.object_measurements {
        put_id(out, &measurement.object).map_err(|_| QuotaError::Internal)?;
        put_u64(out, measurement.encoded_len);
    }

    put_n(out, stored.charge.verified_retained.len()).map_err(|_| QuotaError::Internal)?;
    for fact in &stored.charge.verified_retained {
        put_id(out, &fact.object).map_err(|_| QuotaError::Internal)?;
        let mut flags = 0u64;
        if fact.verified_same_region {
            flags |= 1;
        }
        if fact.authorized_same_scope {
            flags |= 2;
        }
        put_u64(out, flags);
    }
    encode_retained(out, &stored.charge.retained);
    Ok(())
}

fn decode_fixed_16(reader: &mut Reader<'_>, what: &'static str) -> Result<[u8; 16], QuotaError> {
    let span = reader
        .b_exact(16)
        .map_err(|_| QuotaError::LedgerCorrupted(what))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(span.bytes);
    Ok(out)
}

fn decode_stored(reader: &mut Reader<'_>) -> Result<StoredReservation, QuotaError> {
    let id_span = reader
        .b_exact(ReservationId::LEN)
        .map_err(|_| QuotaError::LedgerCorrupted("reservation id"))?;
    let mut id_bytes = [0u8; 16];
    id_bytes.copy_from_slice(id_span.bytes);
    let id = ReservationId::from_array(id_bytes);
    let domain = decode_fixed_16(reader, "domain")?;
    let org = decode_fixed_16(reader, "org")?;
    let account = decode_fixed_16(reader, "account")?;
    let region_span = reader
        .b_max(REGION_MAX_BYTES)
        .map_err(|_| QuotaError::LedgerCorrupted("region"))?;
    let scope = QuotaScope::new(domain, org, account, region_span.bytes.to_vec())
        .map_err(|_| QuotaError::LedgerCorrupted("region"))?;
    let generation = reader
        .u64()
        .map_err(|_| QuotaError::LedgerCorrupted("generation"))?;
    let encoded_work_bytes = reader
        .u64()
        .map_err(|_| QuotaError::LedgerCorrupted("encoded work"))?;
    let operation_count = reader
        .u64()
        .map_err(|_| QuotaError::LedgerCorrupted("operation count"))?;
    let mut proof_u64 =
        |what: &'static str| reader.u64().map_err(|_| QuotaError::LedgerCorrupted(what));
    let proof_io = ProofIoCharge {
        decoded_bytes: proof_u64("proof decoded bytes")?,
        expansion_count: proof_u64("proof expansion count")?,
        expanded_bytes: proof_u64("proof expanded bytes")?,
        signature_checks: proof_u64("proof signature checks")?,
        path_checks: proof_u64("proof path checks")?,
        outbound_bytes: proof_u64("proof outbound bytes")?,
    };
    let staged_peak_bytes = reader
        .u64()
        .map_err(|_| QuotaError::LedgerCorrupted("staged peak"))?;

    let measurement_count = reader
        .count(70)
        .map_err(|_| QuotaError::LedgerCorrupted("measurement count"))?;
    let mut object_measurements = Vec::with_capacity(measurement_count);
    let mut closure_objects = Vec::with_capacity(measurement_count);
    for _ in 0..measurement_count {
        let object = reader
            .id()
            .map_err(|_| QuotaError::LedgerCorrupted("measurement object"))?;
        let encoded_len = reader
            .u64()
            .map_err(|_| QuotaError::LedgerCorrupted("measurement length"))?;
        closure_objects.push(object.clone());
        object_measurements.push(CasObjectMeasurement {
            object,
            encoded_len,
        });
    }

    let retention_count = reader
        .count(70)
        .map_err(|_| QuotaError::LedgerCorrupted("retention count"))?;
    let mut verified_retained = Vec::with_capacity(retention_count);
    for _ in 0..retention_count {
        let object = reader
            .id()
            .map_err(|_| QuotaError::LedgerCorrupted("retention object"))?;
        let flags = reader
            .u64_range(0, 3)
            .map_err(|_| QuotaError::LedgerCorrupted("retention flags"))?;
        verified_retained.push(RetentionVerification {
            object,
            verified_same_region: flags & 1 != 0,
            authorized_same_scope: flags & 2 != 0,
        });
    }
    let retained = decode_retained(reader)?;
    let charge = GroupCharge {
        encoded_work_bytes,
        operation_count,
        proof_io,
        staged_peak_bytes,
        closure_objects,
        object_measurements,
        verified_retained,
        retained,
    };
    derive_closure_accounting(&charge)
        .map_err(|_| QuotaError::LedgerCorrupted("closure accounting"))?;
    Ok(StoredReservation {
        id,
        scope,
        generation,
        charge,
    })
}

fn encode_event(event: &LedgerEvent) -> Result<Vec<u8>, QuotaError> {
    let mut out = Vec::new();
    out.extend_from_slice(LEDGER_MAGIC);
    put_u64(&mut out, event.sequence());
    match event {
        LedgerEvent::Reserve { stored, .. } => {
            put_u64(&mut out, EVENT_RESERVE);
            encode_stored(&mut out, stored)?;
        }
        LedgerEvent::Commit {
            id,
            generation,
            residual_bytes,
            ..
        } => {
            put_u64(&mut out, EVENT_COMMIT);
            put_b(&mut out, id.as_bytes()).map_err(|_| QuotaError::Internal)?;
            put_u64(&mut out, *generation);
            put_u64(&mut out, *residual_bytes);
        }
        LedgerEvent::Abort {
            id,
            generation,
            residual_bytes,
            ..
        } => {
            put_u64(&mut out, EVENT_ABORT);
            put_b(&mut out, id.as_bytes()).map_err(|_| QuotaError::Internal)?;
            put_u64(&mut out, *generation);
            put_u64(&mut out, *residual_bytes);
        }
    }
    let checksum = digest::digest(&digest::SHA256, &out);
    out.extend_from_slice(checksum.as_ref());
    if out.len() > MAX_LEDGER_EVENT_BYTES {
        return Err(QuotaError::LedgerFull);
    }
    Ok(out)
}

fn decode_event(bytes: &[u8]) -> Result<LedgerEvent, QuotaError> {
    if bytes.len() > MAX_LEDGER_EVENT_BYTES {
        return Err(QuotaError::LedgerCorrupted("oversized event"));
    }
    if bytes.len() < LEDGER_CHECKSUM_BYTES {
        return Err(QuotaError::LedgerCorrupted("truncated event checksum"));
    }
    let body_len = bytes
        .len()
        .checked_sub(LEDGER_CHECKSUM_BYTES)
        .ok_or(QuotaError::LedgerCorrupted("truncated event checksum"))?;
    let (body, checksum) = bytes.split_at(body_len);
    let expected = digest::digest(&digest::SHA256, body);
    if !constant_time_eq(expected.as_ref(), checksum) {
        return Err(QuotaError::LedgerCorrupted("event checksum"));
    }
    let mut reader = Reader::new(body);
    reader
        .tag(LEDGER_MAGIC)
        .map_err(|_| QuotaError::LedgerCorrupted("magic"))?;
    let sequence = reader
        .u64()
        .map_err(|_| QuotaError::LedgerCorrupted("sequence"))?;
    let kind = reader
        .u64_in(&[EVENT_RESERVE, EVENT_COMMIT, EVENT_ABORT])
        .map_err(|_| QuotaError::LedgerCorrupted("event kind"))?;
    let event = if kind == EVENT_RESERVE {
        LedgerEvent::Reserve {
            sequence,
            stored: Box::new(decode_stored(&mut reader)?),
        }
    } else {
        let span = reader
            .b_exact(ReservationId::LEN)
            .map_err(|_| QuotaError::LedgerCorrupted("terminal reservation id"))?;
        let mut id_bytes = [0u8; 16];
        id_bytes.copy_from_slice(span.bytes);
        let id = ReservationId::from_array(id_bytes);
        let generation = reader
            .u64()
            .map_err(|_| QuotaError::LedgerCorrupted("terminal generation"))?;
        let residual_bytes = reader
            .u64()
            .map_err(|_| QuotaError::LedgerCorrupted("terminal residual bytes"))?;
        if kind == EVENT_COMMIT {
            LedgerEvent::Commit {
                sequence,
                id,
                generation,
                residual_bytes,
            }
        } else {
            LedgerEvent::Abort {
                sequence,
                id,
                generation,
                residual_bytes,
            }
        }
    };
    reader
        .finish()
        .map_err(|_| QuotaError::LedgerCorrupted("trailing bytes"))?;
    if encode_event(&event)? != bytes {
        return Err(QuotaError::LedgerCorrupted("noncanonical event"));
    }
    Ok(event)
}

fn encoded_id_len(id: &TypedId) -> Result<usize, QuotaError> {
    validate_typed_id(id)?;
    let alg_len = checked_add_usize(4, id.alg.name().len())?;
    let digest_len = checked_add_usize(4, id.digest.len())?;
    checked_add_usize(alg_len, digest_len)
}

fn encoded_stored_len(stored: &StoredReservation) -> Result<usize, QuotaError> {
    let mut len = checked_add_usize(4, ReservationId::LEN)?;
    for fixed in [
        stored.scope.domain.len(),
        stored.scope.org.len(),
        stored.scope.account.len(),
    ] {
        len = checked_add_usize(len, 4)?;
        len = checked_add_usize(len, fixed)?;
    }
    len = checked_add_usize(len, 4)?;
    len = checked_add_usize(len, stored.scope.region.len())?;
    for _ in 0..10 {
        len = checked_add_usize(len, 8)?;
    }
    len = checked_add_usize(len, 4)?;
    for measurement in &stored.charge.object_measurements {
        len = checked_add_usize(len, encoded_id_len(&measurement.object)?)?;
        len = checked_add_usize(len, 8)?;
    }
    len = checked_add_usize(len, 4)?;
    for fact in &stored.charge.verified_retained {
        len = checked_add_usize(len, encoded_id_len(&fact.object)?)?;
        len = checked_add_usize(len, 8)?;
    }
    for _ in 0..16 {
        len = checked_add_usize(len, 8)?;
    }
    Ok(len)
}

fn encoded_reserve_event_len(stored: &StoredReservation) -> Result<usize, QuotaError> {
    let fixed = checked_add_usize(LEDGER_MAGIC.len(), 8)?;
    let fixed = checked_add_usize(fixed, 8)?;
    checked_add_usize(
        checked_add_usize(fixed, encoded_stored_len(stored)?)?,
        LEDGER_CHECKSUM_BYTES,
    )
}

fn terminal_event_len(id: ReservationId) -> Result<u64, QuotaError> {
    let event = LedgerEvent::Commit {
        sequence: 0,
        id,
        generation: 0,
        residual_bytes: 0,
    };
    let bytes = encode_event(&event)?;
    u64::try_from(bytes.len()).map_err(|_| QuotaError::AccountingOverflow)
}

/// Current accounted usage for one quota dimension.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaUsage {
    /// Non-refundable ingress/work bytes across active, committed and aborted requests.
    pub encoded_work_bytes: u64,
    /// Non-refundable operation/check count across all requests.
    pub operation_count: u64,
    /// Proof bytes decoded across all requests.
    pub proof_decoded_bytes: u64,
    /// Proof expansion count across all requests.
    pub proof_expansion_count: u64,
    /// Cumulative expanded proof bytes across all requests.
    pub proof_expanded_bytes: u64,
    /// Proof signature checks across all requests.
    pub proof_signature_checks: u64,
    /// Proof path checks across all requests.
    pub proof_path_checks: u64,
    /// Authorized outbound proof bytes across all requests.
    pub proof_outbound_bytes: u64,
    /// Currently active reservation count.
    pub active_reservations: u64,
    /// Outstanding staged peak bytes for active reservations.
    pub staged_bytes: u64,
    /// Active, committed, and conservatively retained aborted bytes, excluding ledger metadata.
    pub retained_bytes: u64,
    /// Backup component of active/committed retained bytes.
    pub backup_bytes: u64,
    /// Immutable ledger metadata bytes, including pre-reserved terminal events.
    pub ledger_metadata_bytes: u64,
    /// Terminal event bytes already materialized in the ledger.
    pub terminal_metadata_bytes: u64,
    /// Physical bytes currently chargeable in the dimension.
    pub physical_bytes: u64,
}

impl QuotaUsage {
    fn add_record(&mut self, record: &ReservationRecord) -> Result<(), QuotaError> {
        let totals = record.reservation.totals;
        self.encoded_work_bytes =
            checked_add_u64(self.encoded_work_bytes, totals.encoded_work_bytes)?;
        self.operation_count = checked_add_u64(self.operation_count, totals.operation_count)?;
        self.proof_decoded_bytes =
            checked_add_u64(self.proof_decoded_bytes, totals.proof_io.decoded_bytes)?;
        self.proof_expansion_count =
            checked_add_u64(self.proof_expansion_count, totals.proof_io.expansion_count)?;
        self.proof_expanded_bytes =
            checked_add_u64(self.proof_expanded_bytes, totals.proof_io.expanded_bytes)?;
        self.proof_signature_checks = checked_add_u64(
            self.proof_signature_checks,
            totals.proof_io.signature_checks,
        )?;
        self.proof_path_checks =
            checked_add_u64(self.proof_path_checks, totals.proof_io.path_checks)?;
        self.proof_outbound_bytes =
            checked_add_u64(self.proof_outbound_bytes, totals.proof_io.outbound_bytes)?;
        match record.status {
            ReservationStatus::Active => {
                self.ledger_metadata_bytes =
                    checked_add_u64(self.ledger_metadata_bytes, totals.ledger_metadata_bytes)?;
                self.active_reservations = checked_add_u64(self.active_reservations, 1)?;
                self.staged_bytes = checked_add_u64(self.staged_bytes, totals.staged_peak_bytes)?;
                self.retained_bytes = checked_add_u64(self.retained_bytes, totals.retained_bytes)?;
                self.backup_bytes = checked_add_u64(self.backup_bytes, totals.backup_bytes)?;
                self.physical_bytes = checked_add_u64(self.physical_bytes, totals.physical_bytes)?;
            }
            ReservationStatus::Committed => {
                let terminal_len = terminal_event_len(record.reservation.id)?;
                self.ledger_metadata_bytes = checked_add_u64(
                    self.ledger_metadata_bytes,
                    totals
                        .ledger_metadata_bytes
                        .checked_sub(terminal_len)
                        .ok_or(QuotaError::Internal)?,
                )?;
                self.terminal_metadata_bytes =
                    checked_add_u64(self.terminal_metadata_bytes, terminal_len)?;
                let retained =
                    checked_add_u64(totals.retained_bytes, record.terminal_residual_bytes)?;
                self.retained_bytes = checked_add_u64(self.retained_bytes, retained)?;
                self.backup_bytes = checked_add_u64(self.backup_bytes, totals.backup_bytes)?;
                let durable_physical = checked_add_u64(retained, totals.ledger_metadata_bytes)?;
                self.physical_bytes = checked_add_u64(self.physical_bytes, durable_physical)?;
            }
            ReservationStatus::Aborted => {
                let terminal_len = terminal_event_len(record.reservation.id)?;
                self.ledger_metadata_bytes = checked_add_u64(
                    self.ledger_metadata_bytes,
                    totals
                        .ledger_metadata_bytes
                        .checked_sub(terminal_len)
                        .ok_or(QuotaError::Internal)?,
                )?;
                self.terminal_metadata_bytes =
                    checked_add_u64(self.terminal_metadata_bytes, terminal_len)?;
                self.retained_bytes =
                    checked_add_u64(self.retained_bytes, record.terminal_residual_bytes)?;
                self.backup_bytes = checked_add_u64(self.backup_bytes, totals.backup_bytes)?;
                self.physical_bytes = checked_add_u64(
                    self.physical_bytes,
                    checked_add_u64(record.terminal_residual_bytes, totals.ledger_metadata_bytes)?,
                )?;
            }
        }
        Ok(())
    }

    fn value(&self, resource: QuotaResource) -> u64 {
        match resource {
            QuotaResource::EncodedWorkBytes => self.encoded_work_bytes,
            QuotaResource::OperationCount => self.operation_count,
            QuotaResource::ProofDecodedBytes => self.proof_decoded_bytes,
            QuotaResource::ProofExpansionCount => self.proof_expansion_count,
            QuotaResource::ProofExpandedBytes => self.proof_expanded_bytes,
            QuotaResource::ProofSignatureChecks => self.proof_signature_checks,
            QuotaResource::ProofPathChecks => self.proof_path_checks,
            QuotaResource::ProofOutboundBytes => self.proof_outbound_bytes,
            QuotaResource::ActiveReservations => self.active_reservations,
            QuotaResource::StagedBytes => self.staged_bytes,
            QuotaResource::RetainedBytes => self.retained_bytes,
            QuotaResource::BackupBytes => self.backup_bytes,
            QuotaResource::PhysicalBytes => self.physical_bytes,
        }
    }
}

#[derive(Debug, Default)]
struct ScopeUsageIndex {
    domain: BTreeMap<[u8; 16], QuotaUsage>,
    org: BTreeMap<[u8; 16], QuotaUsage>,
    account: BTreeMap<[u8; 16], QuotaUsage>,
    region: BTreeMap<Vec<u8>, QuotaUsage>,
}

impl ScopeUsageIndex {
    fn adjust(
        &mut self,
        scope: &QuotaScope,
        delta: QuotaUsage,
        add: bool,
    ) -> Result<(), QuotaError> {
        for usage in [
            self.domain.entry(scope.domain).or_default(),
            self.org.entry(scope.org).or_default(),
            self.account.entry(scope.account).or_default(),
            self.region.entry(scope.region.clone()).or_default(),
        ] {
            adjust_usage(usage, delta, add)?;
        }
        Ok(())
    }

    fn get(&self, dimension: BudgetDimension, scope: &QuotaScope) -> QuotaUsage {
        match dimension {
            BudgetDimension::Domain => self.domain.get(&scope.domain),
            BudgetDimension::Org => self.org.get(&scope.org),
            BudgetDimension::Account => self.account.get(&scope.account),
            BudgetDimension::Region => self.region.get(&scope.region),
            BudgetDimension::Request => None,
        }
        .copied()
        .unwrap_or_default()
    }
}

fn usage_for_record(record: &ReservationRecord) -> Result<QuotaUsage, QuotaError> {
    let mut usage = QuotaUsage::default();
    usage.add_record(record)?;
    Ok(usage)
}

fn adjust_usage(target: &mut QuotaUsage, delta: QuotaUsage, add: bool) -> Result<(), QuotaError> {
    macro_rules! adjust_field {
        ($field:ident) => {
            target.$field = if add {
                checked_add_u64(target.$field, delta.$field)?
            } else {
                target
                    .$field
                    .checked_sub(delta.$field)
                    .ok_or(QuotaError::Internal)?
            };
        };
    }
    adjust_field!(encoded_work_bytes);
    adjust_field!(operation_count);
    adjust_field!(proof_decoded_bytes);
    adjust_field!(proof_expansion_count);
    adjust_field!(proof_expanded_bytes);
    adjust_field!(proof_signature_checks);
    adjust_field!(proof_path_checks);
    adjust_field!(proof_outbound_bytes);
    adjust_field!(active_reservations);
    adjust_field!(staged_bytes);
    adjust_field!(retained_bytes);
    adjust_field!(backup_bytes);
    adjust_field!(ledger_metadata_bytes);
    adjust_field!(terminal_metadata_bytes);
    adjust_field!(physical_bytes);
    Ok(())
}

/// Usage at all four required dimensions for one scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScopedUsage {
    /// Domain-wide usage.
    pub domain: QuotaUsage,
    /// Organization usage.
    pub org: QuotaUsage,
    /// Delegating-account usage.
    pub account: QuotaUsage,
    /// Region usage.
    pub region: QuotaUsage,
}

/// Recovery facts reported after replaying the durable prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Number of immutable events replayed.
    pub events_replayed: u64,
    /// Reservations recovered in active state.
    pub active_reservations: Vec<ReservationId>,
    /// Reservations recovered in committed state.
    pub committed_reservations: Vec<ReservationId>,
    /// Reservations recovered in aborted state.
    pub aborted_reservations: Vec<ReservationId>,
}

/// Result of a successful or idempotent commit transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaCommit {
    /// Reservation identifier.
    pub id: ReservationId,
    /// Durable generation supplied by the caller.
    pub generation: u64,
    /// Retained physical bytes, including unverified staging residue and ledger metadata.
    pub committed_physical_bytes: u64,
    /// Whether the exact commit had already been recorded.
    pub already_committed: bool,
}

/// Result of a successful or idempotent abort transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaAbort {
    /// Reservation identifier.
    pub id: ReservationId,
    /// Durable generation supplied by the caller.
    pub generation: u64,
    /// Bytes known to have been physically reclaimed. This remains zero unless
    /// a caller proves reclamation; this ledger has no deletion operation.
    pub released_physical_bytes: u64,
    /// Whether the exact abort had already been recorded.
    pub already_aborted: bool,
}

fn check_request_preflight(charge: &GroupCharge, limits: ByteLimits) -> Result<(), QuotaError> {
    const PREFLIGHT_RESOURCES: [QuotaResource; 9] = [
        QuotaResource::EncodedWorkBytes,
        QuotaResource::OperationCount,
        QuotaResource::ProofDecodedBytes,
        QuotaResource::ProofExpansionCount,
        QuotaResource::ProofExpandedBytes,
        QuotaResource::ProofSignatureChecks,
        QuotaResource::ProofPathChecks,
        QuotaResource::ProofOutboundBytes,
        QuotaResource::StagedBytes,
    ];
    for resource in PREFLIGHT_RESOURCES {
        let amount = match resource {
            QuotaResource::EncodedWorkBytes => charge.encoded_work_bytes,
            QuotaResource::OperationCount => charge.operation_count,
            QuotaResource::ProofDecodedBytes => charge.proof_io.decoded_bytes,
            QuotaResource::ProofExpansionCount => charge.proof_io.expansion_count,
            QuotaResource::ProofExpandedBytes => charge.proof_io.expanded_bytes,
            QuotaResource::ProofSignatureChecks => charge.proof_io.signature_checks,
            QuotaResource::ProofPathChecks => charge.proof_io.path_checks,
            QuotaResource::ProofOutboundBytes => charge.proof_io.outbound_bytes,
            QuotaResource::StagedBytes => charge.staged_peak_bytes,
            QuotaResource::ActiveReservations
            | QuotaResource::RetainedBytes
            | QuotaResource::BackupBytes
            | QuotaResource::PhysicalBytes => return Err(QuotaError::Internal),
        };
        let limit = resource_limit(limits, resource);
        if amount > limit {
            return Err(QuotaError::BudgetExceeded(BudgetExceeded::new(
                BudgetDimension::Request,
                resource,
                limit,
                0,
                amount,
            )));
        }
    }
    Ok(())
}

fn resource_limit(limits: ByteLimits, resource: QuotaResource) -> u64 {
    match resource {
        QuotaResource::EncodedWorkBytes => limits.max_encoded_work_bytes,
        QuotaResource::OperationCount => limits.max_operations,
        QuotaResource::ProofDecodedBytes => limits.max_proof_decoded_bytes,
        QuotaResource::ProofExpansionCount => limits.max_proof_expansions,
        QuotaResource::ProofExpandedBytes => limits.max_proof_expanded_bytes,
        QuotaResource::ProofSignatureChecks => limits.max_proof_signature_checks,
        QuotaResource::ProofPathChecks => limits.max_proof_path_checks,
        QuotaResource::ProofOutboundBytes => limits.max_proof_outbound_bytes,
        QuotaResource::ActiveReservations => limits.max_active_reservations,
        QuotaResource::StagedBytes => limits.max_staged_bytes,
        QuotaResource::RetainedBytes => limits.max_retained_bytes,
        QuotaResource::BackupBytes => limits.max_backup_bytes,
        QuotaResource::PhysicalBytes => limits.max_physical_bytes,
    }
}

fn reservation_amount(totals: &ReservationTotals, resource: QuotaResource) -> u64 {
    match resource {
        QuotaResource::EncodedWorkBytes => totals.encoded_work_bytes,
        QuotaResource::OperationCount => totals.operation_count,
        QuotaResource::ProofDecodedBytes => totals.proof_io.decoded_bytes,
        QuotaResource::ProofExpansionCount => totals.proof_io.expansion_count,
        QuotaResource::ProofExpandedBytes => totals.proof_io.expanded_bytes,
        QuotaResource::ProofSignatureChecks => totals.proof_io.signature_checks,
        QuotaResource::ProofPathChecks => totals.proof_io.path_checks,
        QuotaResource::ProofOutboundBytes => totals.proof_io.outbound_bytes,
        QuotaResource::ActiveReservations => 1,
        QuotaResource::StagedBytes => totals.staged_peak_bytes,
        QuotaResource::RetainedBytes => totals.retained_bytes,
        QuotaResource::BackupBytes => totals.backup_bytes,
        QuotaResource::PhysicalBytes => totals.physical_bytes,
    }
}

/// Durable quota reservation ledger.
///
/// The ledger is recovered before use, so unknown existing accounting state is
/// never silently treated as empty. All operations are synchronous in the
/// sans-I/O core: an event is created and its parent directory synchronized
/// before in-memory state changes.
#[derive(Debug)]
pub struct QuotaLedger<S> {
    storage: S,
    limits: QuotaLimits,
    records: BTreeMap<ReservationId, ReservationRecord>,
    active_encoded_bytes: u64,
    usage_index: ScopeUsageIndex,
    next_sequence: u64,
}

impl<S: StorageFs> QuotaLedger<S> {
    /// Recovers the durable ledger prefix and reconstructs all reservation state.
    ///
    /// An empty prefix is a new ledger. If a non-prefix gap is detected, or any
    /// present event is noncanonical or inconsistent, recovery fails closed.
    /// Existing usage is reconstructed even when it exceeds newly configured
    /// lower limits; those lower limits apply only to subsequent admissions.
    pub fn recover(storage: S, limits: QuotaLimits) -> Result<(Self, RecoveryReport), QuotaError> {
        let head_path = ledger_head_path()?;
        let mut storage = storage;
        let manifest_head = match read_optional_object(&mut storage, &head_path)? {
            Some(bytes) => Some(decode_ledger_head(&bytes)?),
            None => None,
        };
        let mut ledger = Self {
            storage,
            limits,
            records: BTreeMap::new(),
            active_encoded_bytes: 0,
            usage_index: ScopeUsageIndex::default(),
            next_sequence: 0,
        };
        let mut report = RecoveryReport::default();
        let expected_head = manifest_head.unwrap_or(0);
        for sequence in 0..MAX_LEDGER_EVENTS {
            let path = event_path(sequence)?;
            let Some(bytes) = read_optional_object(&mut ledger.storage, &path)? else {
                if sequence < expected_head {
                    return Err(QuotaError::LedgerCorrupted("missing acknowledged event"));
                }
                if manifest_head.is_none() && sequence > 0 {
                    for later_sequence in sequence
                        .checked_add(1)
                        .ok_or(QuotaError::AccountingOverflow)?
                        ..MAX_LEDGER_EVENTS
                    {
                        if read_optional_object(&mut ledger.storage, &event_path(later_sequence)?)?
                            .is_some()
                        {
                            return Err(QuotaError::LedgerCorrupted("non-prefix event sequence"));
                        }
                    }
                }
                if sequence == expected_head {
                    break;
                }
                break;
            };
            let event = decode_event(&bytes)?;
            if event.sequence() != sequence {
                return Err(QuotaError::LedgerCorrupted("sequence mismatch"));
            }
            ledger.apply_event(event, bytes.len())?;
            report.events_replayed = checked_add_u64(report.events_replayed, 1)?;
            ledger.next_sequence = sequence
                .checked_add(1)
                .ok_or(QuotaError::AccountingOverflow)?;
        }
        if ledger.next_sequence == MAX_LEDGER_EVENTS {
            let overflow_path = event_path(MAX_LEDGER_EVENTS)?;
            if read_optional_object(&mut ledger.storage, &overflow_path)?.is_some() {
                return Err(QuotaError::LedgerFull);
            }
        }
        ledger.storage.sync_dir(&ledger_dir_path()?)?;
        if manifest_head != Some(ledger.next_sequence)
            && (manifest_head.is_some() || ledger.next_sequence != 0)
        {
            write_ledger_head(&mut ledger.storage, manifest_head, ledger.next_sequence)?;
        } else {
            ledger
                .storage
                .sync_dir(&StoragePath::parse(b"quota").map_err(|_| QuotaError::Internal)?)?;
        }
        for (id, record) in &ledger.records {
            match record.status {
                ReservationStatus::Active => report.active_reservations.push(*id),
                ReservationStatus::Committed => report.committed_reservations.push(*id),
                ReservationStatus::Aborted => report.aborted_reservations.push(*id),
            }
        }
        Ok((ledger, report))
    }

    /// Borrows the storage adapter.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows the storage adapter for simulator fault injection.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the ledger and returns the storage adapter.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Returns the current lifecycle status of a reservation.
    pub fn status(&self, id: ReservationId) -> Option<ReservationStatus> {
        self.records.get(&id).map(|record| record.status)
    }

    /// Borrows a reservation if present.
    pub fn reservation(&self, id: ReservationId) -> Option<&Reservation> {
        self.records.get(&id).map(|record| &record.reservation)
    }

    /// Borrows the charge input while it remains resident for an active reservation.
    /// Completed reservations can be loaded with [`Self::load_charge`].
    pub fn charge(&self, id: ReservationId) -> Option<&GroupCharge> {
        self.records.get(&id)?.active_charge.as_ref()
    }

    /// Loads the complete persisted charge input for reconciliation. Completed
    /// reservations keep only compact retry and usage records in memory.
    pub fn load_charge(&mut self, id: ReservationId) -> Result<Option<GroupCharge>, QuotaError> {
        let Some(record) = self.records.get(&id) else {
            return Ok(None);
        };
        if let Some(charge) = &record.active_charge {
            return Ok(Some(charge.clone()));
        }
        let bytes = read_required_object(&mut self.storage, &event_path(record.reserve_sequence)?)?;
        match decode_event(&bytes)? {
            LedgerEvent::Reserve { stored, sequence }
                if sequence == record.reserve_sequence
                    && retry_fingerprint(&stored)? == record.retry_fingerprint =>
            {
                Ok(Some(stored.charge))
            }
            _ => Err(QuotaError::LedgerCorrupted(
                "reconciliation reserve mismatch",
            )),
        }
    }

    /// Deterministic identifiers of every reservation in `status`.
    pub fn reservations_with_status(&self, status: ReservationStatus) -> Vec<ReservationId> {
        self.records
            .iter()
            .filter_map(|(id, record)| (record.status == status).then_some(*id))
            .collect()
    }

    /// Computes usage in all four dimensions for `scope`.
    ///
    /// This is a checked reconstruction over the recovered records; an
    /// arithmetic overflow is an accounting failure rather than a guessed sum.
    pub fn scoped_usage(&self, scope: &QuotaScope) -> Result<ScopedUsage, QuotaError> {
        Ok(ScopedUsage {
            domain: self.usage_index.get(BudgetDimension::Domain, scope),
            org: self.usage_index.get(BudgetDimension::Org, scope),
            account: self.usage_index.get(BudgetDimension::Account, scope),
            region: self.usage_index.get(BudgetDimension::Region, scope),
        })
    }

    /// Atomically validates, budgets and durably records a reservation before staging.
    ///
    /// No storage mutation occurs when validation or budget checking fails.
    /// Repeating the byte-identical active reservation ID/content returns the
    /// existing reservation without appending or charging twice; the same ID
    /// with different content is a conflict. Exact retries after a terminal
    /// transition are refused as terminal because task 3.13 has no response or
    /// final-install state to return.
    pub fn reserve(
        &mut self,
        id: ReservationId,
        scope: QuotaScope,
        generation: u64,
        charge: GroupCharge,
    ) -> Result<Reservation, QuotaError> {
        let stored = StoredReservation {
            id,
            scope,
            generation,
            charge,
        };
        if let Some(existing) = self.records.get(&id) {
            if existing.retry_fingerprint == retry_fingerprint(&stored)? {
                return match existing.status {
                    ReservationStatus::Active => Ok(existing.reservation.clone()),
                    ReservationStatus::Committed | ReservationStatus::Aborted => {
                        Err(QuotaError::TerminalReservation(id))
                    }
                };
            }
            return Err(QuotaError::ReservationConflict(id));
        }
        check_request_preflight(&stored.charge, self.limits.per_request)?;
        let closure = derive_closure_accounting(&stored.charge)?;
        let active_reservations = self
            .records
            .values()
            .filter(|record| record.status == ReservationStatus::Active)
            .count() as u64;
        if !reserve_has_terminal_capacity(self.next_sequence, active_reservations) {
            return Err(QuotaError::LedgerFull);
        }

        let reserve_len = u64::try_from(encoded_reserve_event_len(&stored)?)
            .map_err(|_| QuotaError::AccountingOverflow)?;
        if !active_charge_bytes_allowed(self.active_encoded_bytes, reserve_len) {
            return Err(QuotaError::LedgerFull);
        }
        let terminal_len = terminal_event_len(id)?;
        let head_bytes = if self.next_sequence == 0 {
            LEDGER_HEAD_BYTES
        } else {
            0
        };
        let ledger_metadata_bytes =
            checked_add_u64(checked_add_u64(reserve_len, terminal_len)?, head_bytes)?;
        let closure_accounting = closure.clone();
        let total = totals(&stored.charge, &closure, ledger_metadata_bytes)?;
        self.check_budget(&stored.scope, &total)?;

        let reserve_event = LedgerEvent::Reserve {
            sequence: self.next_sequence,
            stored: Box::new(stored.clone()),
        };
        let reserve_bytes = encode_event(&reserve_event)?;
        if reserve_bytes.len() != usize::try_from(reserve_len).map_err(|_| QuotaError::Internal)? {
            return Err(QuotaError::Internal);
        }
        self.append_encoded_event(&reserve_bytes)?;
        let reservation = Reservation {
            id,
            scope: stored.scope.clone(),
            generation,
            closure: closure_accounting,
            totals: total,
        };
        self.records.insert(
            id,
            ReservationRecord {
                active_charge: Some(stored.charge.clone()),
                retry_fingerprint: retry_fingerprint(&stored)?,
                reserve_sequence: self
                    .next_sequence
                    .checked_sub(1)
                    .ok_or(QuotaError::Internal)?,
                active_encoded_bytes: reserve_len,
                reservation: reservation.clone(),
                status: ReservationStatus::Active,
                terminal_generation: None,
                terminal_residual_bytes: 0,
            },
        );
        let usage = usage_for_record(self.records.get(&id).ok_or(QuotaError::Internal)?)?;
        self.usage_index.adjust(&reservation.scope, usage, true)?;
        self.active_encoded_bytes = checked_add_u64(self.active_encoded_bytes, reserve_len)?;
        Ok(reservation)
    }

    /// Durably records commit of previously reserved work.
    ///
    /// This transition records that the caller independently made the reserved
    /// work durable. Unverified staged bytes remain charged as residual physical
    /// usage. Repeating the exact commit is idempotent and never charges twice.
    pub fn commit(
        &mut self,
        id: ReservationId,
        generation: u64,
    ) -> Result<QuotaCommit, QuotaError> {
        let Some(record) = self.records.get(&id) else {
            return Err(QuotaError::UnknownReservation(id));
        };
        match record.status {
            ReservationStatus::Committed => {
                if record.terminal_generation == Some(generation) {
                    let totals = record.reservation.totals;
                    return Ok(QuotaCommit {
                        id,
                        generation,
                        committed_physical_bytes: checked_add_u64(
                            checked_add_u64(totals.retained_bytes, record.terminal_residual_bytes)?,
                            totals.ledger_metadata_bytes,
                        )?,
                        already_committed: true,
                    });
                }
                return Err(QuotaError::ReservationConflict(id));
            }
            ReservationStatus::Aborted => return Err(QuotaError::ReservationConflict(id)),
            ReservationStatus::Active => {}
        }
        // Every active reservation owns one remaining terminal event slot.
        if self.next_sequence >= MAX_LEDGER_EVENTS {
            return Err(QuotaError::LedgerFull);
        }
        let existing = self.records.get(&id).ok_or(QuotaError::Internal)?;
        let active_bytes = existing.active_encoded_bytes;
        let totals = existing.reservation.totals;
        let scope = existing.reservation.scope.clone();
        let prior_usage = usage_for_record(existing)?;
        let residual_bytes = totals.staged_peak_bytes;
        let event = LedgerEvent::Commit {
            sequence: self.next_sequence,
            id,
            generation,
            residual_bytes,
        };
        let bytes = encode_event(&event)?;
        self.append_encoded_event(&bytes)?;
        self.active_encoded_bytes = self
            .active_encoded_bytes
            .checked_sub(active_bytes)
            .ok_or(QuotaError::Internal)?;
        let record = self.records.get_mut(&id).ok_or(QuotaError::Internal)?;
        record.status = ReservationStatus::Committed;
        record.terminal_generation = Some(generation);
        record.terminal_residual_bytes = residual_bytes;
        record.compact();
        let terminal_usage = usage_for_record(record)?;
        self.usage_index.adjust(&scope, prior_usage, false)?;
        self.usage_index.adjust(&scope, terminal_usage, true)?;
        Ok(QuotaCommit {
            id,
            generation,
            committed_physical_bytes: checked_add_u64(
                checked_add_u64(totals.retained_bytes, residual_bytes)?,
                totals.ledger_metadata_bytes,
            )?,
            already_committed: false,
        })
    }

    /// Durably records verified abort of unpublished work.
    ///
    /// Abort does not refund ingress/work or imply physical deletion. It records
    /// the staged and retained reservation as conservative residual physical
    /// usage. Repeating the exact abort is idempotent.
    pub fn abort(&mut self, id: ReservationId, generation: u64) -> Result<QuotaAbort, QuotaError> {
        let Some(record) = self.records.get(&id) else {
            return Err(QuotaError::UnknownReservation(id));
        };
        let totals = record.reservation.totals;
        let active_bytes = record.active_encoded_bytes;
        let scope = record.reservation.scope.clone();
        let prior_usage = usage_for_record(record)?;
        let residual_bytes = checked_add_u64(totals.staged_peak_bytes, totals.retained_bytes)?;
        match record.status {
            ReservationStatus::Aborted => {
                if record.terminal_generation == Some(generation) {
                    return Ok(QuotaAbort {
                        id,
                        generation,
                        released_physical_bytes: 0,
                        already_aborted: true,
                    });
                }
                return Err(QuotaError::ReservationConflict(id));
            }
            ReservationStatus::Committed => return Err(QuotaError::ReservationConflict(id)),
            ReservationStatus::Active => {}
        }
        if self.next_sequence >= MAX_LEDGER_EVENTS {
            return Err(QuotaError::LedgerFull);
        }
        let event = LedgerEvent::Abort {
            sequence: self.next_sequence,
            id,
            generation,
            residual_bytes,
        };
        let bytes = encode_event(&event)?;
        self.append_encoded_event(&bytes)?;
        self.active_encoded_bytes = self
            .active_encoded_bytes
            .checked_sub(active_bytes)
            .ok_or(QuotaError::Internal)?;
        let record = self.records.get_mut(&id).ok_or(QuotaError::Internal)?;
        record.status = ReservationStatus::Aborted;
        record.terminal_generation = Some(generation);
        record.terminal_residual_bytes = residual_bytes;
        record.compact();
        let terminal_usage = usage_for_record(record)?;
        self.usage_index.adjust(&scope, prior_usage, false)?;
        self.usage_index.adjust(&scope, terminal_usage, true)?;
        Ok(QuotaAbort {
            id,
            generation,
            released_physical_bytes: 0,
            already_aborted: false,
        })
    }

    fn check_budget(
        &self,
        scope: &QuotaScope,
        totals: &ReservationTotals,
    ) -> Result<(), QuotaError> {
        const RESOURCES: [QuotaResource; 13] = [
            QuotaResource::EncodedWorkBytes,
            QuotaResource::OperationCount,
            QuotaResource::ProofDecodedBytes,
            QuotaResource::ProofExpansionCount,
            QuotaResource::ProofExpandedBytes,
            QuotaResource::ProofSignatureChecks,
            QuotaResource::ProofPathChecks,
            QuotaResource::ProofOutboundBytes,
            QuotaResource::ActiveReservations,
            QuotaResource::StagedBytes,
            QuotaResource::RetainedBytes,
            QuotaResource::BackupBytes,
            QuotaResource::PhysicalBytes,
        ];
        for resource in RESOURCES {
            let limit = resource_limit(self.limits.per_request, resource);
            let additional = reservation_amount(totals, resource);
            if additional > limit {
                return Err(QuotaError::BudgetExceeded(BudgetExceeded::new(
                    BudgetDimension::Request,
                    resource,
                    limit,
                    0,
                    additional,
                )));
            }
        }
        for dimension in [
            BudgetDimension::Domain,
            BudgetDimension::Org,
            BudgetDimension::Account,
            BudgetDimension::Region,
        ] {
            let current = self.usage_index.get(dimension, scope);
            let limits = match dimension {
                BudgetDimension::Domain => self.limits.domain,
                BudgetDimension::Org => self.limits.org,
                BudgetDimension::Account => self.limits.account,
                BudgetDimension::Region => self.limits.region,
                BudgetDimension::Request => return Err(QuotaError::Internal),
            };
            for resource in RESOURCES {
                let limit = resource_limit(limits, resource);
                let additional = reservation_amount(totals, resource);
                let current_value = current.value(resource);
                let projected = current_value.checked_add(additional);
                if projected.is_none_or(|value| value > limit) {
                    return Err(QuotaError::BudgetExceeded(BudgetExceeded::new(
                        dimension,
                        resource,
                        limit,
                        current_value,
                        additional,
                    )));
                }
            }
        }
        Ok(())
    }

    fn append_encoded_event(&mut self, bytes: &[u8]) -> Result<(), QuotaError> {
        let path = event_path(self.next_sequence)?;
        match self.storage.create_exclusive(&path, bytes) {
            Ok(()) => {}
            Err(StorageFailure::AlreadyExists) => {
                let existing = read_required_object(&mut self.storage, &path)?;
                if existing != bytes {
                    return Err(QuotaError::LedgerCorrupted("event bytes conflict"));
                }
            }
            Err(failure) => return Err(QuotaError::Storage(failure)),
        }
        self.storage.sync_dir(&ledger_dir_path()?)?;
        let next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(QuotaError::AccountingOverflow)?;
        let prior_head = (self.next_sequence != 0).then_some(self.next_sequence);
        write_ledger_head(&mut self.storage, prior_head, next_sequence)?;
        self.next_sequence = next_sequence;
        Ok(())
    }

    fn apply_event(&mut self, event: LedgerEvent, event_len: usize) -> Result<(), QuotaError> {
        match event {
            LedgerEvent::Reserve { stored, sequence } => {
                let stored = *stored;
                if self.records.contains_key(&stored.id) {
                    return Err(QuotaError::LedgerCorrupted("duplicate reservation"));
                }
                let closure = derive_closure_accounting(&stored.charge)
                    .map_err(|_| QuotaError::LedgerCorrupted("closure accounting"))?;
                let fingerprint = retry_fingerprint(&stored)?;
                let reserve_len =
                    u64::try_from(event_len).map_err(|_| QuotaError::AccountingOverflow)?;
                let terminal_len = terminal_event_len(stored.id)?;
                let head_bytes = if sequence == 0 { LEDGER_HEAD_BYTES } else { 0 };
                let ledger_metadata_bytes =
                    checked_add_u64(checked_add_u64(reserve_len, terminal_len)?, head_bytes)?;
                let total = totals(&stored.charge, &closure, ledger_metadata_bytes)?;
                let reservation = Reservation {
                    id: stored.id,
                    scope: stored.scope.clone(),
                    generation: stored.generation,
                    closure,
                    totals: total,
                };
                let active_encoded_bytes =
                    u64::try_from(event_len).map_err(|_| QuotaError::AccountingOverflow)?;
                self.active_encoded_bytes = self
                    .active_encoded_bytes
                    .checked_add(active_encoded_bytes)
                    .filter(|total| *total <= MAX_ACTIVE_LEDGER_BYTES)
                    .ok_or(QuotaError::LedgerCorrupted("active data bound"))?;
                self.records.insert(
                    stored.id,
                    ReservationRecord {
                        active_charge: Some(stored.charge.clone()),
                        retry_fingerprint: fingerprint,
                        reserve_sequence: sequence,
                        active_encoded_bytes,
                        reservation,
                        status: ReservationStatus::Active,
                        terminal_generation: None,
                        terminal_residual_bytes: 0,
                    },
                );
                let record = self.records.get(&stored.id).ok_or(QuotaError::Internal)?;
                self.usage_index.adjust(
                    &record.reservation.scope,
                    usage_for_record(record)?,
                    true,
                )?;
                let active_count = self
                    .records
                    .values()
                    .filter(|record| record.status == ReservationStatus::Active)
                    .count() as u64;
                let remaining = MAX_LEDGER_EVENTS
                    .checked_sub(self.next_sequence)
                    .ok_or(QuotaError::LedgerCorrupted("event sequence overflow"))?;
                if active_count > remaining {
                    return Err(QuotaError::LedgerCorrupted("unreserved terminal slots"));
                }
            }
            LedgerEvent::Commit {
                id,
                generation,
                residual_bytes,
                ..
            }
            | LedgerEvent::Abort {
                id,
                generation,
                residual_bytes,
                ..
            } => {
                let expected_len = terminal_event_len(id)?;
                let actual_len =
                    u64::try_from(event_len).map_err(|_| QuotaError::AccountingOverflow)?;
                if actual_len != expected_len {
                    return Err(QuotaError::LedgerCorrupted("terminal event length"));
                }
                let Some(record) = self.records.get_mut(&id) else {
                    return Err(QuotaError::LedgerCorrupted("terminal without reservation"));
                };
                if record.status != ReservationStatus::Active {
                    return Err(QuotaError::LedgerCorrupted("duplicate terminal transition"));
                }
                let scope = record.reservation.scope.clone();
                let prior_usage = usage_for_record(record)?;
                let totals = record.reservation.totals;
                let expected_residual = match event {
                    LedgerEvent::Commit { .. } => totals.staged_peak_bytes,
                    LedgerEvent::Abort { .. } => {
                        checked_add_u64(totals.staged_peak_bytes, totals.retained_bytes)?
                    }
                    LedgerEvent::Reserve { .. } => return Err(QuotaError::Internal),
                };
                if residual_bytes != expected_residual {
                    return Err(QuotaError::LedgerCorrupted("terminal residual accounting"));
                }
                record.status = match event {
                    LedgerEvent::Commit { .. } => ReservationStatus::Committed,
                    LedgerEvent::Abort { .. } => ReservationStatus::Aborted,
                    LedgerEvent::Reserve { .. } => return Err(QuotaError::Internal),
                };
                record.terminal_generation = Some(generation);
                record.terminal_residual_bytes = residual_bytes;
                self.active_encoded_bytes = self
                    .active_encoded_bytes
                    .checked_sub(record.active_encoded_bytes)
                    .ok_or(QuotaError::LedgerCorrupted("active data accounting"))?;
                record.compact();
                let terminal_usage = usage_for_record(record)?;
                self.usage_index.adjust(&scope, prior_usage, false)?;
                self.usage_index.adjust(&scope, terminal_usage, true)?;
            }
        }
        Ok(())
    }
}

fn read_optional_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Option<Vec<u8>>, QuotaError> {
    match read_object_impl(storage, path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(ReadOutcome::NotFound) => Ok(None),
        Err(ReadOutcome::Failure(failure)) => Err(QuotaError::Storage(failure)),
        Err(ReadOutcome::Protocol) => Err(QuotaError::Storage(internal_backend())),
    }
}

fn read_required_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, QuotaError> {
    match read_object_impl(storage, path) {
        Ok(bytes) => Ok(bytes),
        Err(ReadOutcome::NotFound) => Err(QuotaError::Storage(StorageFailure::NotFound)),
        Err(ReadOutcome::Failure(failure)) => Err(QuotaError::Storage(failure)),
        Err(ReadOutcome::Protocol) => Err(QuotaError::Storage(internal_backend())),
    }
}

enum ReadOutcome {
    NotFound,
    Failure(StorageFailure),
    Protocol,
}

fn read_object_impl<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, ReadOutcome> {
    let mut bytes = Vec::new();
    let mut offset = 0u64;
    let mut chunk = vec![0u8; LEDGER_READ_CHUNK_BYTES];
    loop {
        let count = match storage.read_at(path, offset, &mut chunk) {
            Ok(count) => count,
            Err(StorageFailure::NotFound) if offset == 0 && bytes.is_empty() => {
                return Err(ReadOutcome::NotFound);
            }
            Err(failure) => return Err(ReadOutcome::Failure(failure)),
        };
        if count > chunk.len() {
            return Err(ReadOutcome::Protocol);
        }
        if count == 0 {
            return Ok(bytes);
        }
        let next_len = bytes
            .len()
            .checked_add(count)
            .ok_or(ReadOutcome::Protocol)?;
        if next_len > MAX_LEDGER_EVENT_BYTES {
            return Err(ReadOutcome::Protocol);
        }
        let Some(source) = chunk.get(..count) else {
            return Err(ReadOutcome::Protocol);
        };
        bytes.extend_from_slice(source);
        let count_u64 = u64::try_from(count).map_err(|_| ReadOutcome::Protocol)?;
        offset = offset.checked_add(count_u64).ok_or(ReadOutcome::Protocol)?;
        if count < chunk.len() {
            return Ok(bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rec_codec::HashAlg;

    fn id(byte: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![byte; 48],
        }
    }

    #[test]
    fn closure_derivation_is_exact_and_conservative() {
        let first = id(1);
        let second = id(2);
        let charge = GroupCharge {
            encoded_work_bytes: 10,
            operation_count: 2,
            proof_io: ProofIoCharge::default(),
            staged_peak_bytes: 20,
            closure_objects: vec![first.clone(), second.clone()],
            object_measurements: vec![
                CasObjectMeasurement {
                    object: first.clone(),
                    encoded_len: 100,
                },
                CasObjectMeasurement {
                    object: second.clone(),
                    encoded_len: 200,
                },
            ],
            verified_retained: vec![RetentionVerification {
                object: first.clone(),
                verified_same_region: true,
                authorized_same_scope: true,
            }],
            retained: RetainedBytes::default(),
        };
        let derived = derive_closure_accounting(&charge).expect("derived closure");
        assert_eq!(derived.new_objects, vec![second]);
        assert_eq!(derived.reused_objects, vec![first]);
        assert_eq!(derived.new_cas_bytes, 200);
        assert_eq!(derived.reused_cas_bytes, 100);
    }

    #[test]
    fn missing_closure_measurement_refuses_before_accounting() {
        let object = id(7);
        let charge = GroupCharge {
            encoded_work_bytes: 0,
            operation_count: 0,
            proof_io: ProofIoCharge::default(),
            staged_peak_bytes: 0,
            closure_objects: vec![object.clone()],
            object_measurements: Vec::new(),
            verified_retained: Vec::new(),
            retained: RetainedBytes::default(),
        };
        assert_eq!(
            derive_closure_accounting(&charge),
            Err(QuotaError::IncompleteClosure { object })
        );
    }

    #[test]
    fn reserve_slot_budget_preserves_one_terminal_slot_per_active_reservation() {
        assert!(reserve_has_terminal_capacity(MAX_LEDGER_EVENTS - 3, 1));
        assert!(!reserve_has_terminal_capacity(MAX_LEDGER_EVENTS - 2, 1));
        assert!(!reserve_has_terminal_capacity(MAX_LEDGER_EVENTS - 1, 0));
    }

    #[test]
    fn active_charge_memory_budget_is_aggregate_and_checked() {
        assert!(active_charge_bytes_allowed(MAX_ACTIVE_LEDGER_BYTES - 1, 1));
        assert!(!active_charge_bytes_allowed(MAX_ACTIVE_LEDGER_BYTES, 1));
        assert!(!active_charge_bytes_allowed(u64::MAX, 1));
    }
}
