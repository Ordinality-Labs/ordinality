//! Durable hosted witness-request coordination and receipt issuance (M6 task 2.2).
//!
//! This reducer composes the M4 witness-quorum publisher rather than repeating
//! signature verification. Its caller supplies the typed [`WitnessQuorumReport`]
//! only after that publisher has validated the exact note and strict evidence.
//! The reducer owns the hosted idempotency, subject uniqueness, bounded
//! outstanding-work, chain-link and recovery contract:
//!
//! 1. canonical request bytes are stored before pending state advances;
//! 2. exact note, strict and chain-link evidence is encoded into an immutable
//!    receipt object before completed state advances;
//! 3. a receipt is returned only after the completed state and its parent
//!    directory are durable;
//! 4. exact retries recover and compare those bytes, never issue a second
//!    logical receipt, and different bytes under one request ID conflict.
//!
//! The reducer is sans-I/O. Storage durability and compare-and-publish behavior
//! are supplied through [`StorageFs`]; transport authentication and scheduling
//! remain adapter responsibilities.
//!
//! Each pending request stores its complete canonical input, including policy
//! and roster epochs, in the durable state record; receipts repeat those pins.
//! This permits exact historical recovery after coordinator rotation. The M4
//! `WitnessQuorumPins` publisher remains epoch-zero only. New non-zero-epoch
//! evidence is admitted through `new_verified_v2`, which requires the exact
//! `VerifiedRosterEpoch` capability produced by signed roster-transition
//! verification; unverified recovery constructors remain available only for
//! byte-recovery of receipts already issued under older pins.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::error::StorageFailure;
use crate::hosted_enrollment::HostedScope;
use crate::rec_codec::{
    put_b, put_n, put_u64, HashAlg, Reader, RecordError, RecordErrorKind, TypedId,
};
use crate::roster_transition::{verify_witness_roster_pin, VerifiedRosterEpoch};
use crate::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use crate::witness_quorum::{
    verify_report_evidence, WitnessQuorumError, WitnessQuorumPins, WitnessQuorumReport,
    WitnessQuorumVerifiers,
};
use crate::witness_quorum_v2::WitnessQuorumV2Pins;

/// Maximum client-selected witness request ID bytes.
pub const MAX_WITNESS_REQUEST_ID_BYTES: usize = 128;
/// Maximum incomplete witness requests per scoped service reducer.
pub const MAX_OUTSTANDING_WITNESS_REQUESTS: usize = 8;
/// Maximum tracked witness publication heads inherited from reconciliation.
pub const MAX_TRACKED_WITNESS_HEADS: usize = 32;
/// Maximum strict heads carried by one receipt.
pub const MAX_WITNESS_STRICT_HEADS: usize = 32;
/// Maximum chain-link evidence objects carried by one receipt.
pub const MAX_WITNESS_CHAIN_LINKS: usize = 32;
/// Maximum bytes of one chain-link evidence object.
pub const MAX_WITNESS_CHAIN_LINK_BYTES: usize = 1_048_576;
/// Maximum exact evidence bytes copied into one receipt.
pub const MAX_WITNESS_EVIDENCE_BYTES: usize = 262_144;
/// Maximum submit attempts allowed by the hosted witness adapter policy.
pub const MAX_WITNESS_SUBMISSION_ATTEMPTS: u8 = 4;
/// Maximum polls allowed while waiting for a witness response.
pub const MAX_WITNESS_POLL_ATTEMPTS: u8 = 12;
/// Maximum exponential retry delay.
pub const MAX_WITNESS_BACKOFF_MS: u64 = 500;
/// Maximum accepted tree-size lag between the observed head and request.
pub const MAX_WITNESS_TREE_LAG: u64 = 8;

const STATE_TAG: &[u8] = b"pqvcs/hosted-witness/state/v2\0";
const REQUEST_TAG: &[u8] = b"pqvcs/hosted-witness/request/v1\0";
const RECEIPT_TAG: &[u8] = b"pqvcs/hosted-witness/receipt/v1\0";
const MAX_STATE_BYTES: usize = 600_000;
const MAX_REQUEST_BYTES: usize = 16_384;
const MAX_RECEIPT_BYTES: usize = 1_048_576;
const STATUS_PENDING: u64 = 1;
const STATUS_COMPLETE: u64 = 2;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn hex48(bytes: [u8; 48]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(96);
    for byte in bytes {
        out.push(char::from(
            *HEX.get(usize::from(byte) / 16).unwrap_or(&b'0'),
        ));
        out.push(char::from(
            *HEX.get(usize::from(byte) % 16).unwrap_or(&b'0'),
        ));
    }
    out
}

fn put_typed_id(out: &mut Vec<u8>, id: &TypedId) -> Result<(), RecordError> {
    put_b(out, id.alg.name())?;
    put_b(out, &id.digest)
}

fn read_typed_id(reader: &mut Reader<'_>) -> Result<TypedId, RecordError> {
    let at = reader.pos();
    let alg_span = reader.b()?;
    let alg = HashAlg::from_name(alg_span.bytes)
        .ok_or_else(|| RecordError::new(RecordErrorKind::InvalidValue, at))?;
    let digest = reader.b()?.bytes.to_vec();
    if digest.len() != alg.width() {
        return Err(RecordError::new(RecordErrorKind::Malformed, at));
    }
    Ok(TypedId { alg, digest })
}

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn malformed(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, at)
}

/// Exact policy pin under which witness evidence is admitted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WitnessPolicyPin {
    /// Policy identifier.
    pub policy_id: [u8; 48],
    /// Canonical policy digest.
    pub digest: [u8; 48],
    /// Monotonic policy epoch.
    pub epoch: u64,
    /// Policy format/version selected by the release.
    pub version: u64,
}

impl WitnessPolicyPin {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.policy_id)?;
        put_b(out, &self.digest)?;
        put_u64(out, self.epoch);
        put_u64(out, self.version);
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let policy_id: [u8; 48] = reader.k()?;
        let digest: [u8; 48] = reader.k()?;
        Ok(Self {
            policy_id,
            digest,
            epoch: reader.u64()?,
            version: reader.u64()?,
        })
    }
}

/// Exact roster pin under which witness evidence is admitted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WitnessRosterPin {
    /// Canonical roster digest.
    pub digest: [u8; 48],
    /// Authorized roster epoch. Epoch zero is genesis; non-zero epochs are
    /// admitted only because the caller separately verified an authorized
    /// policy transition.
    pub epoch: u64,
    /// Required distinct operators.
    pub q: u64,
    /// Maximum Byzantine operators used by the chain-intersection rule.
    pub f: u64,
    /// Sorted distinct operator IDs.
    pub operators: BTreeSet<[u8; 16]>,
}

impl WitnessRosterPin {
    fn valid(&self) -> bool {
        let n = u64::try_from(self.operators.len()).unwrap_or(u64::MAX);
        self.q >= 1
            && self.q <= n
            && self.f < self.q
            && self.q.saturating_mul(2) > n.saturating_add(self.f)
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.digest)?;
        put_u64(out, self.epoch);
        put_u64(out, self.q);
        put_u64(out, self.f);
        put_n(out, self.operators.len())?;
        for operator in &self.operators {
            put_b(out, operator)?;
        }
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let digest: [u8; 48] = reader.k()?;
        let epoch = reader.u64()?;
        let q = reader.u64()?;
        let f = reader.u64()?;
        let count = reader.count(20)?;
        if count > 64 {
            return Err(malformed(reader.pos()));
        }
        let mut operators = BTreeSet::new();
        let mut previous = None;
        for _ in 0..count {
            let at = reader.pos();
            let operator: [u8; 16] = reader.d()?;
            if previous.is_some_and(|old| operator <= old) || !operators.insert(operator) {
                return Err(invalid(at));
            }
            previous = Some(operator);
        }
        let pin = Self {
            digest,
            epoch,
            q,
            f,
            operators,
        };
        if pin.valid() {
            Ok(pin)
        } else {
            Err(invalid(reader.pos()))
        }
    }
}

/// Exact publication subject for which a receipt may be issued.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WitnessPublicationPin {
    /// Publication origin bytes.
    pub origin: Vec<u8>,
    /// Publication tree size bound by the note.
    pub tree_size: u64,
    /// Publication tree root bound by the note.
    pub tree_root: Vec<u8>,
    /// Strict per-head payload IDs required by policy, sorted and unique.
    pub strict_heads: Vec<TypedId>,
}

impl WitnessPublicationPin {
    fn valid(&self) -> bool {
        !self.origin.is_empty()
            && self.tree_size != 0
            && self.tree_root.len() == 32
            && self.strict_heads.len() <= MAX_WITNESS_STRICT_HEADS
            && self
                .strict_heads
                .windows(2)
                .all(|pair| pair.first() < pair.get(1))
    }

    fn subject_digest(&self) -> Result<[u8; 48], RecordError> {
        let mut bytes = Vec::new();
        self.encode(&mut bytes)?;
        Ok(sha384(&bytes))
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.origin)?;
        put_u64(out, self.tree_size);
        put_b(out, &self.tree_root)?;
        put_n(out, self.strict_heads.len())?;
        for head in &self.strict_heads {
            put_typed_id(out, head)?;
        }
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let origin = reader.b()?.bytes.to_vec();
        let tree_size = reader.u64()?;
        let tree_root = reader.b()?.bytes.to_vec();
        let count = reader.count(4)?;
        if count > MAX_WITNESS_STRICT_HEADS {
            return Err(malformed(reader.pos()));
        }
        let mut strict_heads = Vec::new();
        for _ in 0..count {
            strict_heads.push(read_typed_id(reader)?);
        }
        let pin = Self {
            origin,
            tree_size,
            tree_root,
            strict_heads,
        };
        if pin.valid() {
            Ok(pin)
        } else {
            Err(invalid(reader.pos()))
        }
    }
}

/// Canonical scoped witness request input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedWitnessRequest {
    /// Nonempty bounded idempotency identifier.
    pub request_id: Vec<u8>,
    /// Exact policy pin.
    pub policy: WitnessPolicyPin,
    /// Exact roster pin.
    pub roster: WitnessRosterPin,
    /// Exact publication subject.
    pub publication: WitnessPublicationPin,
}

impl HostedWitnessRequest {
    /// Validates and canonicalizes a request.
    pub fn validate(&self) -> Result<(), HostedWitnessError> {
        if self.request_id.is_empty() || self.request_id.len() > MAX_WITNESS_REQUEST_ID_BYTES {
            return Err(HostedWitnessError::MalformedInput("requestId"));
        }
        if !self.roster.valid() {
            return Err(HostedWitnessError::MalformedInput("roster"));
        }
        if !self.publication.valid() {
            return Err(HostedWitnessError::MalformedInput("publication"));
        }
        Ok(())
    }

    /// Canonical immutable request bytes.
    pub fn encode_vec(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(REQUEST_TAG);
        put_u64(&mut out, 1);
        put_b(&mut out, &self.request_id)?;
        self.policy.encode(&mut out)?;
        self.roster.encode(&mut out)?;
        self.publication.encode(&mut out)?;
        Ok(out)
    }

    /// Canonical digest used by idempotency and conflict detection.
    pub fn digest(&self) -> Result<[u8; 48], HostedWitnessError> {
        Ok(sha384(
            &self
                .encode_vec()
                .map_err(HostedWitnessError::RequestCodec)?,
        ))
    }

    /// Decodes exact canonical immutable request bytes.
    pub fn decode_vec(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut reader = Reader::new(bytes);
        reader.tag(REQUEST_TAG)?;
        if reader.u64()? != 1 {
            return Err(invalid(0));
        }
        let request_id = reader.b()?.bytes.to_vec();
        let policy = WitnessPolicyPin::decode(&mut reader)?;
        let roster = WitnessRosterPin::decode(&mut reader)?;
        let publication = WitnessPublicationPin::decode(&mut reader)?;
        reader.finish()?;
        let request = Self {
            request_id,
            policy,
            roster,
            publication,
        };
        if request.validate().is_ok() {
            Ok(request)
        } else {
            Err(invalid(0))
        }
    }
}

/// Typed evidence that the current quorum links to one prior quorum.
///
/// The bytes must equal the exact previously stored receipt bytes. The typed
/// operator set is checked against that receipt's verified quorum; caller
/// supplied operator IDs and evidence bytes are never accepted on assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessChainLink {
    /// Previous publication tree size.
    pub previous_tree_size: u64,
    /// Previous publication tree root.
    pub previous_tree_root: Vec<u8>,
    /// Distinct operators in the previous quorum.
    pub previous_operators: BTreeSet<[u8; 16]>,
    /// Exact canonical bytes of the prior stored receipt.
    pub evidence: Vec<u8>,
}

/// Explicit bounded work policy for adapters driving witness submission and polling.
/// The reducer remains sans-I/O; callers must consume a budget before each attempt
/// or poll and honor the returned delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessWorkBudget {
    deadline_ms: u64,
    last_now_ms: u64,
    submissions: u8,
    polls: u8,
}

impl WitnessWorkBudget {
    /// Starts one bounded work interval with an absolute deadline.
    pub fn new(now_ms: u64, deadline_ms: u64) -> Result<Self, HostedWitnessError> {
        if deadline_ms <= now_ms {
            return Err(HostedWitnessError::WorkBudgetExceeded("deadline"));
        }
        Ok(Self {
            deadline_ms,
            last_now_ms: now_ms,
            submissions: 0,
            polls: 0,
        })
    }

    /// Consumes one submit attempt and returns its capped exponential backoff.
    pub fn submission_attempt(&mut self, now_ms: u64) -> Result<u64, HostedWitnessError> {
        self.check_clock(now_ms)?;
        if self.submissions >= MAX_WITNESS_SUBMISSION_ATTEMPTS {
            return Err(HostedWitnessError::WorkBudgetExceeded("submissionAttempts"));
        }
        self.submissions = self.submissions.saturating_add(1);
        Ok(backoff_ms(self.submissions).min(self.deadline_ms.saturating_sub(now_ms)))
    }

    /// Consumes one response poll after checking the absolute deadline.
    pub fn poll(
        &mut self,
        now_ms: u64,
        observed_tree_size: u64,
        requested_tree_size: u64,
    ) -> Result<u64, HostedWitnessError> {
        self.check_clock(now_ms)?;
        if requested_tree_size.saturating_sub(observed_tree_size) > MAX_WITNESS_TREE_LAG {
            return Err(HostedWitnessError::WorkBudgetExceeded("treeLag"));
        }
        if self.polls >= MAX_WITNESS_POLL_ATTEMPTS {
            return Err(HostedWitnessError::WorkBudgetExceeded("pollAttempts"));
        }
        self.polls = self.polls.saturating_add(1);
        Ok(backoff_ms(self.polls).min(self.deadline_ms.saturating_sub(now_ms)))
    }

    fn check_clock(&mut self, now_ms: u64) -> Result<(), HostedWitnessError> {
        if now_ms < self.last_now_ms {
            return Err(HostedWitnessError::WorkBudgetExceeded(
                "clockMovedBackwards",
            ));
        }
        if now_ms >= self.deadline_ms {
            return Err(HostedWitnessError::WorkBudgetExceeded("deadline"));
        }
        self.last_now_ms = now_ms;
        Ok(())
    }
}

fn backoff_ms(attempt: u8) -> u64 {
    25u64
        .saturating_mul(
            1u64.checked_shl(u32::from(attempt.saturating_sub(1)))
                .unwrap_or(u64::MAX),
        )
        .min(MAX_WITNESS_BACKOFF_MS)
}

/// Completion input for one previously opened request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedWitnessCompletion<'a> {
    /// Canonical request pins. Exact retries repeat this value byte-for-byte.
    pub request: &'a HostedWitnessRequest,
    /// Typed report produced by the M4 witness-quorum publisher.
    pub report: &'a WitnessQuorumReport,
    /// Chain links to completed earlier quorums. Empty is valid only when no
    /// earlier receipt exists in this scoped reducer.
    pub chain_links: &'a [WitnessChainLink],
}

/// Exact replayable hosted witness receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedWitnessReceipt {
    /// Canonical request digest.
    pub request_digest: [u8; 48],
    /// Exact policy pin.
    pub policy: WitnessPolicyPin,
    /// Exact roster pin.
    pub roster: WitnessRosterPin,
    /// Exact publication pin.
    pub publication: WitnessPublicationPin,
    /// Distinct counted operators.
    pub operators: BTreeSet<[u8; 16]>,
    /// Exact signed publication note bytes.
    pub signed_note: Vec<u8>,
    /// Exact strict evidence items.
    pub strict_items: Vec<Vec<u8>>,
    /// Exact chain-link evidence bytes.
    pub chain_link_evidence: Vec<Vec<u8>>,
    /// Digest of the canonical receipt bytes.
    pub receipt_digest: [u8; 48],
}

impl HostedWitnessReceipt {
    fn encode_content(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        out.extend_from_slice(RECEIPT_TAG);
        put_u64(out, 1);
        put_b(out, &self.request_digest)?;
        self.policy.encode(out)?;
        self.roster.encode(out)?;
        self.publication.encode(out)?;
        put_n(out, self.operators.len())?;
        for operator in &self.operators {
            put_b(out, operator)?;
        }
        put_b(out, &self.signed_note)?;
        put_n(out, self.strict_items.len())?;
        for item in &self.strict_items {
            put_b(out, item)?;
        }
        put_n(out, self.chain_link_evidence.len())?;
        for item in &self.chain_link_evidence {
            put_b(out, item)?;
        }
        Ok(())
    }

    /// Canonical immutable receipt bytes.
    pub fn encode_vec(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        self.encode_content(&mut out)?;
        Ok(out)
    }

    /// Builds a receipt whose digest field is derived from canonical content.
    pub fn seal(mut self) -> Result<Self, RecordError> {
        self.receipt_digest = [0u8; 48];
        self.receipt_digest = sha384(&self.encode_vec()?);
        Ok(self)
    }

    /// Decodes exact canonical immutable receipt bytes.
    pub fn decode_vec(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut reader = Reader::new(bytes);
        reader.tag(RECEIPT_TAG)?;
        if reader.u64()? != 1 {
            return Err(invalid(0));
        }
        let request_digest: [u8; 48] = reader.k()?;
        let policy = WitnessPolicyPin::decode(&mut reader)?;
        let roster = WitnessRosterPin::decode(&mut reader)?;
        let publication = WitnessPublicationPin::decode(&mut reader)?;
        let operator_count = reader.count(20)?;
        if operator_count > 64 {
            return Err(malformed(reader.pos()));
        }
        let mut operators = BTreeSet::new();
        let mut previous_operator = None;
        for _ in 0..operator_count {
            let at = reader.pos();
            let operator: [u8; 16] = reader.d()?;
            if previous_operator.is_some_and(|previous| operator <= previous)
                || !operators.insert(operator)
            {
                return Err(invalid(at));
            }
            previous_operator = Some(operator);
        }
        let signed_note = reader.b()?.bytes.to_vec();
        let strict_count = reader.count(4)?;
        if strict_count > 1024 {
            return Err(malformed(reader.pos()));
        }
        let mut strict_items = Vec::new();
        for _ in 0..strict_count {
            strict_items.push(reader.b()?.bytes.to_vec());
        }
        let chain_count = reader.count(4)?;
        if chain_count > MAX_WITNESS_CHAIN_LINKS {
            return Err(malformed(reader.pos()));
        }
        let mut chain_link_evidence = Vec::new();
        for _ in 0..chain_count {
            chain_link_evidence.push(reader.b()?.bytes.to_vec());
        }
        reader.finish()?;
        let mut receipt = Self {
            request_digest,
            policy,
            roster,
            publication,
            operators,
            signed_note,
            strict_items,
            chain_link_evidence,
            receipt_digest: [0u8; 48],
        };
        receipt = receipt.seal()?;
        Ok(receipt)
    }
}

/// Witness mutation outcome using hosted outcome vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedWitnessOutcome {
    /// A new bounded pending request was accepted and made durable.
    AcceptedPending {
        /// Canonical request digest.
        request_digest: [u8; 48],
        /// Number of incomplete requests including this one.
        outstanding: usize,
    },
    /// A receipt was newly issued after durable evidence and state.
    AcceptedReceipt(Box<HostedWitnessReceipt>),
    /// Exact retry of a still incomplete request; no mutation occurred.
    InertPending {
        /// Canonical request digest.
        request_digest: [u8; 48],
    },
    /// Exact retry of a completed request; the first receipt bytes are returned.
    InertRetry(Box<HostedWitnessReceipt>),
    /// Same request ID or same publication subject with different bytes.
    Conflict(&'static str),
    /// Bounded work cannot be accepted now; includes the required next action.
    Incomplete {
        /// Missing condition or exhausted budget.
        condition: &'static str,
        /// Bounded next action.
        next_action: &'static str,
    },
}

/// Scoped reconciliation result used after a lost response or restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedWitnessReconciliation {
    /// No durable request exists for this scoped request ID.
    Absent,
    /// Request is pending. `receipt_present` says whether a durable immutable
    /// receipt already exists and may be recovered by exact retry.
    Pending {
        /// Whether immutable receipt bytes are present and exact.
        receipt_present: bool,
    },
    /// Completed state and exact receipt bytes are durable.
    Complete(Box<HostedWitnessReceipt>),
    /// Durable bytes conflict with their scoped pins or canonical digest.
    Conflicting(&'static str),
}

/// Why hosted witness coordination failed or refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedWitnessError {
    /// Caller input is malformed before allocation.
    MalformedInput(&'static str),
    /// Request bytes are not canonical.
    RequestCodec(RecordError),
    /// State bytes are not canonical.
    StateCodec(RecordError),
    /// Receipt bytes are not canonical.
    ReceiptCodec(RecordError),
    /// The typed quorum report does not bind the exact request.
    ReportMismatch(&'static str),
    /// Distinct-operator quorum is insufficient.
    QuorumInsufficient {
        /// Required distinct operators.
        required: u64,
        /// Seen distinct operators.
        seen: u64,
    },
    /// Required strict-head evidence is absent or mismatched.
    StrictHeadMissing,
    /// Chain evidence is absent, discontinuous or has insufficient intersection.
    ChainInsufficient(&'static str),
    /// Immutable evidence occupied by different bytes.
    ForkHaltEvidence,
    /// Stored state violates a semantic invariant.
    InvalidState(&'static str),
    /// A bounded adapter attempt, poll, deadline, or lag allowance was exhausted.
    WorkBudgetExceeded(&'static str),
    /// Compare-and-publish precondition was lost.
    PublishConflict(StorageFailure),
    /// Storage failed; the mutation result is indeterminate until reconciliation.
    Storage(StorageFailure),
}

impl HostedWitnessError {
    /// Stable machine-readable refusal or failure code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_HOSTED_WITNESS_INPUT",
            Self::RequestCodec(error) | Self::StateCodec(error) | Self::ReceiptCodec(error) => {
                error.kind.code()
            }
            Self::ReportMismatch(field) => match field {
                &"strictHeads" => "ERR_PCC_WITNESS_MISMATCH",
                _ => "ERR_HOSTED_WITNESS_MISMATCH",
            },
            Self::QuorumInsufficient { .. } => "ERR_PCC_WITNESS_QUORUM_INSUFFICIENT",
            Self::StrictHeadMissing => "ERR_PCC_WITNESS_MISMATCH",
            Self::ChainInsufficient(_) => "ERR_PCC_WITNESS_INTERSECTION_INSUFFICIENT",
            Self::ForkHaltEvidence => "ERR_HOSTED_WITNESS_FORK_HALT_EVIDENCE",
            Self::InvalidState(_) => "ERR_HOSTED_WITNESS_STATE",
            Self::WorkBudgetExceeded(_) => "ERR_HOSTED_WITNESS_BUDGET",
            Self::PublishConflict(error) | Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for HostedWitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl Error for HostedWitnessError {}

/// Relative hosted witness storage locations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedWitnessPaths {
    state: StoragePath,
    requests: StoragePath,
    receipts: StoragePath,
}

impl HostedWitnessPaths {
    /// Creates disjoint state and immutable-object locations.
    pub fn new(
        state: StoragePath,
        requests: StoragePath,
        receipts: StoragePath,
    ) -> Result<Self, HostedWitnessError> {
        if state.is_root()
            || overlap(&state, &requests)
            || overlap(&state, &receipts)
            || overlap(&requests, &receipts)
        {
            return Err(HostedWitnessError::MalformedInput("paths"));
        }
        Ok(Self {
            state,
            requests,
            receipts,
        })
    }

    /// Mutable scoped coordinator state object.
    pub fn state(&self) -> &StoragePath {
        &self.state
    }

    fn object_path(
        directory: &StoragePath,
        digest: [u8; 48],
    ) -> Result<StoragePath, HostedWitnessError> {
        let mut bytes = directory.as_bytes();
        if !bytes.is_empty() {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(hex48(digest).as_bytes());
        StoragePath::parse(&bytes).map_err(|_| HostedWitnessError::MalformedInput("paths"))
    }

    /// Immutable request-object path for a canonical request digest.
    pub fn request_path(&self, digest: [u8; 48]) -> Result<StoragePath, HostedWitnessError> {
        Self::object_path(&self.requests, digest)
    }

    /// Immutable receipt-object path keyed by the canonical request digest.
    ///
    /// Keying by request rather than receipt digest is deliberate: after a
    /// crash before completed state advanced, scoped reconciliation can find
    /// the recovery object without knowing the not-yet-returned receipt digest.
    pub fn receipt_path(
        &self,
        request_digest: [u8; 48],
    ) -> Result<StoragePath, HostedWitnessError> {
        Self::object_path(&self.receipts, request_digest)
    }
}

fn overlap(left: &StoragePath, right: &StoragePath) -> bool {
    let left: Vec<_> = left.segments().collect();
    let right: Vec<_> = right.segments().collect();
    let count = left.len().min(right.len());
    left.get(..count) == right.get(..count)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RequestRecord {
    request_id: Vec<u8>,
    input_digest: [u8; 48],
    request_bytes: Vec<u8>,
    subject_digest: [u8; 48],
    tree_size: u64,
    tree_root: Vec<u8>,
    status: u64,
    receipt_digest: Option<[u8; 48]>,
}

impl RequestRecord {
    fn complete(&self) -> bool {
        self.status == STATUS_COMPLETE
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    revision: u64,
    scope: HostedScope,
    requests: Vec<RequestRecord>,
}

impl State {
    fn initial(scope: HostedScope) -> Self {
        Self {
            revision: 0,
            scope,
            requests: Vec::new(),
        }
    }

    fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(STATE_TAG);
        put_u64(&mut out, 2);
        put_u64(&mut out, self.revision);
        self.scope.encode(&mut out)?;
        put_n(&mut out, self.requests.len())?;
        for record in &self.requests {
            put_b(&mut out, &record.request_id)?;
            put_b(&mut out, &record.input_digest)?;
            put_b(&mut out, &record.request_bytes)?;
            put_b(&mut out, &record.subject_digest)?;
            put_u64(&mut out, record.tree_size);
            put_b(&mut out, &record.tree_root)?;
            put_u64(&mut out, record.status);
            match record.receipt_digest {
                Some(digest) => {
                    put_u64(&mut out, 1);
                    put_b(&mut out, &digest)?;
                }
                None => put_u64(&mut out, 0),
            }
        }
        Ok(out)
    }

    fn decode(bytes: &[u8], scope: &HostedScope) -> Result<Self, RecordError> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(malformed(0));
        }
        let mut reader = Reader::new(bytes);
        reader.tag(STATE_TAG)?;
        if reader.u64()? != 2 {
            return Err(invalid(0));
        }
        let revision = reader.u64()?;
        let stored_scope = HostedScope::decode(&mut reader)?;
        if &stored_scope != scope {
            return Err(RecordError::new(RecordErrorKind::ScopeMismatch, 0));
        }
        let count = reader.count(4)?;
        if count > MAX_TRACKED_WITNESS_HEADS {
            return Err(malformed(reader.pos()));
        }
        let mut requests = Vec::new();
        for _ in 0..count {
            let at = reader.pos();
            let request_id = reader.b()?.bytes.to_vec();
            let input_digest: [u8; 48] = reader.k()?;
            let request_bytes = reader.b()?.bytes.to_vec();
            let subject_digest: [u8; 48] = reader.k()?;
            let tree_size = reader.u64()?;
            let tree_root = reader.b()?.bytes.to_vec();
            let status = reader.u64()?;
            let has_receipt = reader.u64()?;
            let receipt_digest = match has_receipt {
                0 => None,
                1 => Some(reader.k()?),
                _ => return Err(invalid(at)),
            };
            if request_id.is_empty()
                || request_id.len() > MAX_WITNESS_REQUEST_ID_BYTES
                || tree_root.len() != 32
                || request_bytes.is_empty()
                || request_bytes.len() > MAX_REQUEST_BYTES
                || sha384(&request_bytes) != input_digest
                || !matches!(status, STATUS_PENDING | STATUS_COMPLETE)
                || (status == STATUS_COMPLETE && receipt_digest.is_none())
                || requests.iter().any(|record: &RequestRecord| {
                    record.request_id == request_id || record.subject_digest == subject_digest
                })
            {
                return Err(invalid(at));
            }
            requests.push(RequestRecord {
                request_id,
                input_digest,
                request_bytes,
                subject_digest,
                tree_size,
                tree_root,
                status,
                receipt_digest,
            });
        }
        reader.finish()?;
        Ok(Self {
            revision,
            scope: scope.clone(),
            requests,
        })
    }

    fn find(&self, request_id: &[u8]) -> Option<&RequestRecord> {
        self.requests
            .iter()
            .find(|record| record.request_id == request_id)
    }

    fn outstanding(&self) -> usize {
        self.requests
            .iter()
            .filter(|record| !record.complete())
            .count()
    }
}

/// Sans-I/O durable hosted witness coordinator.
#[derive(Debug)]
pub struct HostedWitnessCoordinator<'a, S> {
    storage: S,
    paths: HostedWitnessPaths,
    scope: HostedScope,
    policy: WitnessPolicyPin,
    roster: WitnessRosterPin,
    verification: Option<HostedWitnessVerification<'a>>,
}

#[derive(Debug)]
struct HostedWitnessVerification<'a> {
    pins: WitnessQuorumPins,
    verifiers: WitnessQuorumVerifiers<'a>,
}

impl<'a, S: StorageFs> HostedWitnessCoordinator<'a, S> {
    /// Creates a coordinator pinned to one scope, policy and roster.
    pub fn new(
        storage: S,
        paths: HostedWitnessPaths,
        scope: HostedScope,
        policy: WitnessPolicyPin,
        roster: WitnessRosterPin,
    ) -> Result<Self, HostedWitnessError> {
        if !roster.valid() {
            return Err(HostedWitnessError::MalformedInput("roster"));
        }
        Ok(Self {
            storage,
            paths,
            scope,
            policy,
            roster,
            verification: None,
        })
    }

    /// Creates a coordinator that can issue receipts after independently
    /// verifying report signatures with the pinned publisher and roster keys.
    pub fn new_verified(
        storage: S,
        paths: HostedWitnessPaths,
        scope: HostedScope,
        policy: WitnessPolicyPin,
        roster: WitnessRosterPin,
        pins: WitnessQuorumPins,
        verifiers: WitnessQuorumVerifiers<'a>,
    ) -> Result<Self, HostedWitnessError> {
        if pins.validate().is_err() {
            return Err(HostedWitnessError::MalformedInput("verificationPins"));
        }
        let expected_roster = WitnessRosterPin {
            digest: digest::digest(
                &digest::SHA384,
                &pins
                    .roster
                    .encode()
                    .map_err(HostedWitnessError::RequestCodec)?,
            )
            .as_ref()
            .try_into()
            .map_err(|_| HostedWitnessError::MalformedInput("verificationRoster"))?,
            epoch: pins.roster.epoch,
            q: pins.roster.q,
            f: pins.roster.f,
            operators: pins
                .roster
                .operators
                .iter()
                .map(|operator| operator.id)
                .collect(),
        };
        if expected_roster != roster {
            return Err(HostedWitnessError::MalformedInput("verificationRoster"));
        }
        let mut coordinator = Self::new(storage, paths, scope, policy, roster)?;
        coordinator.verification = Some(HostedWitnessVerification { pins, verifiers });
        Ok(coordinator)
    }

    /// Creates a verified receipt coordinator for a roster epoch authorized by
    /// signed transition verification.
    ///
    /// This constructor is deliberately narrower than the byte-recovery
    /// constructor: the hosted roster pin must be byte-for-byte the roster in
    /// `verified`, the static publication pins must match that lineage, and
    /// the coordinator policy must be the policy carried by the capability.
    /// Epoch zero remains valid here because genesis is a verified capability;
    /// a bare non-zero integer is never sufficient.
    #[allow(clippy::too_many_arguments)]
    pub fn new_verified_v2(
        storage: S,
        paths: HostedWitnessPaths,
        scope: HostedScope,
        policy: WitnessPolicyPin,
        roster: WitnessRosterPin,
        verified: &VerifiedRosterEpoch,
        v2_pins: &WitnessQuorumV2Pins,
        verifiers: WitnessQuorumVerifiers<'a>,
    ) -> Result<Self, HostedWitnessError> {
        if verify_witness_roster_pin(&roster, verified).is_err() {
            return Err(HostedWitnessError::MalformedInput("verificationRoster"));
        }
        let verified_policy = verified.policy();
        if policy.policy_id != verified_policy.policy_id
            || policy.digest != verified_policy.digest
            || policy.epoch != verified_policy.epoch
        {
            return Err(HostedWitnessError::MalformedInput("verificationPolicy"));
        }
        let pins = v2_pins
            .pins_for_epoch(verified)
            .map_err(|_| HostedWitnessError::MalformedInput("verificationPins"))?;
        let mut coordinator = Self::new(storage, paths, scope, policy, roster)?;
        coordinator.verification = Some(HostedWitnessVerification { pins, verifiers });
        Ok(coordinator)
    }

    /// Opens a bounded pending request. No receipt is implied by acceptance.
    pub fn open_request(
        &mut self,
        request: &HostedWitnessRequest,
    ) -> Result<HostedWitnessOutcome, HostedWitnessError> {
        request.validate()?;
        let input_digest = request.digest()?;
        let subject_digest = request
            .publication
            .subject_digest()
            .map_err(HostedWitnessError::RequestCodec)?;
        let (state, metadata) = self.read_state()?;
        if let Some(existing) = state.find(&request.request_id) {
            let request_bytes = request
                .encode_vec()
                .map_err(HostedWitnessError::RequestCodec)?;
            if existing.input_digest != input_digest || existing.request_bytes != request_bytes {
                return Ok(HostedWitnessOutcome::Conflict("requestId"));
            }
            return if existing.complete() {
                let digest = existing
                    .receipt_digest
                    .ok_or(HostedWitnessError::InvalidState("receiptDigest"))?;
                let receipt = self.read_receipt(input_digest, digest)?;
                Ok(HostedWitnessOutcome::InertRetry(Box::new(receipt)))
            } else {
                Ok(HostedWitnessOutcome::InertPending {
                    request_digest: input_digest,
                })
            };
        }
        self.check_pins(request)?;
        if state
            .requests
            .iter()
            .any(|record| record.subject_digest == subject_digest)
        {
            return Ok(HostedWitnessOutcome::Conflict("publicationSubject"));
        }
        if state.requests.iter().any(|record| {
            record.tree_size == request.publication.tree_size
                && record.tree_root != request.publication.tree_root
        }) {
            return Ok(HostedWitnessOutcome::Conflict("publicationHead"));
        }
        if state.outstanding() >= MAX_OUTSTANDING_WITNESS_REQUESTS {
            return Ok(HostedWitnessOutcome::Incomplete {
                condition: "maxOutstandingWitnessRequests",
                next_action: "complete-or-reconcile-an-outstanding-request",
            });
        }
        if state.requests.len() >= MAX_TRACKED_WITNESS_HEADS {
            return Ok(HostedWitnessOutcome::Incomplete {
                condition: "maxTrackedWitnessHeads",
                next_action: "start-a-new-scoped-witness-epoch",
            });
        }

        let request_bytes = request
            .encode_vec()
            .map_err(HostedWitnessError::RequestCodec)?;
        if request_bytes.len() > MAX_REQUEST_BYTES {
            return Err(HostedWitnessError::MalformedInput("requestBytes"));
        }
        let mut next = state.clone();
        next.revision = next.revision.saturating_add(1);
        next.requests.push(RequestRecord {
            request_id: request.request_id.clone(),
            input_digest,
            request_bytes: request_bytes.clone(),
            subject_digest,
            tree_size: request.publication.tree_size,
            tree_root: request.publication.tree_root.clone(),
            status: STATUS_PENDING,
            receipt_digest: None,
        });
        self.write_state(&next, metadata)?;
        // State contains the exact request bytes, so the immutable copy can be
        // published after the CAS without creating an orphan on a lost race.
        let request_path = self.paths.request_path(input_digest)?;
        self.put_immutable(&request_path, &request_bytes)?;
        Ok(HostedWitnessOutcome::AcceptedPending {
            request_digest: input_digest,
            outstanding: next.outstanding(),
        })
    }

    /// Completes or exactly retries one witness request.
    ///
    /// The typed report must already have been produced by the M4 quorum
    /// publisher. This method checks exact scoped pins and quorum shape before
    /// allocating or returning a receipt.
    pub fn complete_request(
        &mut self,
        completion: &HostedWitnessCompletion<'_>,
    ) -> Result<HostedWitnessOutcome, HostedWitnessError> {
        let request = completion.request;
        request.validate()?;
        let input_digest = request.digest()?;
        let (mut state, metadata) = self.read_state()?;
        self.check_pins(request)?;
        self.validate_report(request, completion.report)?;
        let receipt = self.build_receipt(request, completion)?;
        let receipt_bytes = receipt
            .encode_vec()
            .map_err(HostedWitnessError::ReceiptCodec)?;
        if receipt_bytes.len() > MAX_RECEIPT_BYTES {
            return Err(HostedWitnessError::MalformedInput("receiptBytes"));
        }
        let position = match state.find(&request.request_id) {
            Some(existing) if existing.input_digest != input_digest => {
                return Ok(HostedWitnessOutcome::Conflict("requestId"));
            }
            Some(_) => state
                .requests
                .iter()
                .position(|record| record.request_id == request.request_id),
            None => return Ok(HostedWitnessOutcome::Conflict("unknownRequest")),
        };
        let Some(index) = position else {
            return Err(HostedWitnessError::InvalidState("requestIndex"));
        };
        if state.requests.iter().any(|record| {
            record.request_id != request.request_id
                && record.tree_size == request.publication.tree_size
                && record.tree_root != request.publication.tree_root
        }) {
            return Ok(HostedWitnessOutcome::Conflict("publicationHead"));
        }
        if state
            .requests
            .get(index)
            .is_some_and(|record| record.complete())
        {
            let digest = state
                .requests
                .get(index)
                .and_then(|record| record.receipt_digest)
                .ok_or(HostedWitnessError::InvalidState("receiptDigest"))?;
            let stored = self.read_receipt(input_digest, digest)?;
            if stored
                .encode_vec()
                .map_err(HostedWitnessError::ReceiptCodec)?
                == receipt_bytes
            {
                return Ok(HostedWitnessOutcome::InertRetry(Box::new(stored)));
            }
            return Ok(HostedWitnessOutcome::Conflict("receiptBytes"));
        }

        self.validate_chain_links(&state, completion)?;
        let receipt_path = self.paths.receipt_path(input_digest)?;
        self.put_immutable(&receipt_path, &receipt_bytes)?;
        let Some(record) = state.requests.get_mut(index) else {
            return Err(HostedWitnessError::InvalidState("requestIndex"));
        };
        record.status = STATUS_COMPLETE;
        record.receipt_digest = Some(receipt.receipt_digest);
        state.revision = state.revision.saturating_add(1);
        self.write_state(&state, metadata)?;
        Ok(HostedWitnessOutcome::AcceptedReceipt(Box::new(receipt)))
    }

    /// Reads scoped durable state for explicit reconciliation after an
    /// indeterminate response. This operation never mutates state.
    pub fn reconcile(
        &mut self,
        request_id: &[u8],
    ) -> Result<HostedWitnessReconciliation, HostedWitnessError> {
        if request_id.is_empty() || request_id.len() > MAX_WITNESS_REQUEST_ID_BYTES {
            return Err(HostedWitnessError::MalformedInput("requestId"));
        }
        let (state, _) = self.read_state()?;
        let Some(record) = state.find(request_id) else {
            return Ok(HostedWitnessReconciliation::Absent);
        };
        if record.complete() {
            let digest = record
                .receipt_digest
                .ok_or(HostedWitnessError::InvalidState("receiptDigest"))?;
            return self
                .read_receipt(record.input_digest, digest)
                .map(|receipt| HostedWitnessReconciliation::Complete(Box::new(receipt)));
        }
        let path = self.paths.receipt_path(record.input_digest)?;
        let present = match read_object(&mut self.storage, &path, MAX_RECEIPT_BYTES)
            .map_err(HostedWitnessError::Storage)?
        {
            Some(bytes) => {
                let receipt = HostedWitnessReceipt::decode_vec(&bytes)
                    .map_err(HostedWitnessError::ReceiptCodec)?;
                if receipt.request_digest != record.input_digest
                    || receipt.receipt_digest != sha384(&bytes)
                {
                    return Ok(HostedWitnessReconciliation::Conflicting("receiptBytes"));
                }
                true
            }
            None => false,
        };
        Ok(HostedWitnessReconciliation::Pending {
            receipt_present: present,
        })
    }

    fn check_pins(&self, request: &HostedWitnessRequest) -> Result<(), HostedWitnessError> {
        if request.policy != self.policy {
            return Err(HostedWitnessError::ReportMismatch("policy"));
        }
        if request.roster != self.roster {
            return Err(HostedWitnessError::ReportMismatch("roster"));
        }
        Ok(())
    }

    fn validate_report(
        &self,
        request: &HostedWitnessRequest,
        report: &WitnessQuorumReport,
    ) -> Result<(), HostedWitnessError> {
        if report.response.signed_note.len() > MAX_WITNESS_EVIDENCE_BYTES
            || report
                .response
                .strict_items
                .iter()
                .any(|item| item.len() > MAX_WITNESS_EVIDENCE_BYTES)
        {
            return Err(HostedWitnessError::MalformedInput("evidenceBytes"));
        }
        if report.tree_size != request.publication.tree_size {
            return Err(HostedWitnessError::ReportMismatch("treeSize"));
        }
        if report.tree_root != request.publication.tree_root {
            return Err(HostedWitnessError::ReportMismatch("treeRoot"));
        }
        let Some(verification) = &self.verification else {
            return Err(HostedWitnessError::ReportMismatch("verificationRequired"));
        };
        if request.publication.origin != verification.pins.publication.origin {
            return Err(HostedWitnessError::ReportMismatch("origin"));
        }
        verify_report_evidence(
            &verification.pins,
            report,
            &request.publication.origin,
            &request.publication.strict_heads,
            &verification.verifiers,
        )
        .map_err(Self::map_report_verification_error)?;
        Ok(())
    }

    fn map_report_verification_error(error: WitnessQuorumError) -> HostedWitnessError {
        match error {
            WitnessQuorumError::QuorumNotMet { required, seen } => {
                HostedWitnessError::QuorumInsufficient { required, seen }
            }
            WitnessQuorumError::StrictRequired(_)
            | WitnessQuorumError::StrictEvidence { .. }
            | WitnessQuorumError::Checkpoint(_) => HostedWitnessError::StrictHeadMissing,
            WitnessQuorumError::InvalidNote(_)
            | WitnessQuorumError::UnknownSigner
            | WitnessQuorumError::SignatureUnavailable
            | WitnessQuorumError::HeadMismatch(_)
            | WitnessQuorumError::InvalidInput(_)
            | WitnessQuorumError::InvalidConfig(_)
            | WitnessQuorumError::MonotonicityViolation(_)
            | WitnessQuorumError::ForkHaltEvidence
            | WitnessQuorumError::StateCodec(_)
            | WitnessQuorumError::InvalidState(_)
            | WitnessQuorumError::PublishConflict(_)
            | WitnessQuorumError::Storage(_) => {
                HostedWitnessError::ReportMismatch("cryptographicEvidence")
            }
        }
    }

    fn validate_chain_links(
        &mut self,
        state: &State,
        completion: &HostedWitnessCompletion<'_>,
    ) -> Result<(), HostedWitnessError> {
        if completion.chain_links.len() > MAX_WITNESS_CHAIN_LINKS {
            return Err(HostedWitnessError::ChainInsufficient("tooManyLinks"));
        }
        let completed: Vec<&RequestRecord> = state
            .requests
            .iter()
            .filter(|record| record.complete())
            .collect();
        if completed.is_empty() {
            if completion.chain_links.is_empty() {
                return Ok(());
            }
            return Err(HostedWitnessError::ChainInsufficient("unexpectedLink"));
        }
        if completion.chain_links.is_empty() {
            return Err(HostedWitnessError::ChainInsufficient("missingLink"));
        }
        for link in completion.chain_links {
            if link.evidence.is_empty() || link.evidence.len() > MAX_WITNESS_CHAIN_LINK_BYTES {
                return Err(HostedWitnessError::ChainInsufficient("evidence"));
            }
            let previous = completed
                .iter()
                .find(|record| {
                    record.tree_size == link.previous_tree_size
                        && record.tree_root == link.previous_tree_root
                })
                .ok_or(HostedWitnessError::ChainInsufficient("previousHead"))?;
            let digest = previous
                .receipt_digest
                .ok_or(HostedWitnessError::InvalidState("receiptDigest"))?;
            let verified = self.read_receipt(previous.input_digest, digest)?;
            let verified_bytes = verified
                .encode_vec()
                .map_err(HostedWitnessError::ReceiptCodec)?;
            if link.evidence != verified_bytes {
                return Err(HostedWitnessError::ChainInsufficient("evidence"));
            }
            if link.previous_operators != verified.operators {
                return Err(HostedWitnessError::ChainInsufficient("operators"));
            }
            let intersection = link
                .previous_operators
                .intersection(&completion.report.operators)
                .count();
            let minimum = usize::try_from(self.roster.f.saturating_add(1)).unwrap_or(usize::MAX);
            if intersection < minimum {
                return Err(HostedWitnessError::ChainInsufficient("intersection"));
            }
        }
        Ok(())
    }

    fn build_receipt(
        &self,
        request: &HostedWitnessRequest,
        completion: &HostedWitnessCompletion<'_>,
    ) -> Result<HostedWitnessReceipt, HostedWitnessError> {
        let mut chain_link_evidence = Vec::new();
        for link in completion.chain_links {
            chain_link_evidence.push(link.evidence.clone());
        }
        let receipt = HostedWitnessReceipt {
            request_digest: request.digest()?,
            policy: request.policy.clone(),
            roster: request.roster.clone(),
            publication: request.publication.clone(),
            operators: completion.report.operators.clone(),
            signed_note: completion.report.response.signed_note.clone(),
            strict_items: completion.report.response.strict_items.clone(),
            chain_link_evidence,
            receipt_digest: [0u8; 48],
        };
        receipt.seal().map_err(HostedWitnessError::ReceiptCodec)
    }

    fn read_state(
        &mut self,
    ) -> Result<(State, Option<(u64, crate::storage::FenceToken)>), HostedWitnessError> {
        let path = self.paths.state().clone();
        let metadata = match self.storage.stat(&path) {
            Ok(metadata) => Some((metadata.generation, metadata.fence)),
            Err(StorageFailure::NotFound) => None,
            Err(error) => return Err(HostedWitnessError::Storage(error)),
        };
        let Some(bytes) = read_object(&mut self.storage, &path, MAX_STATE_BYTES)
            .map_err(HostedWitnessError::Storage)?
        else {
            return Ok((State::initial(self.scope.clone()), None));
        };
        let state = State::decode(&bytes, &self.scope).map_err(HostedWitnessError::StateCodec)?;
        Ok((state, metadata))
    }

    fn write_state(
        &mut self,
        state: &State,
        expected: Option<(u64, crate::storage::FenceToken)>,
    ) -> Result<PublishReceipt, HostedWitnessError> {
        let bytes = state.encode().map_err(HostedWitnessError::StateCodec)?;
        let path = self.paths.state().clone();
        let mode = match expected {
            Some((generation, fence)) => PublishMode::ReplaceExpected { generation, fence },
            None => PublishMode::NoReplace,
        };
        let receipt = self
            .storage
            .publish(&path, &bytes, mode)
            .map_err(publish_conflict)?;
        self.storage
            .sync_dir(&path.parent())
            .map_err(HostedWitnessError::Storage)?;
        Ok(receipt)
    }

    fn put_immutable(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), HostedWitnessError> {
        match self.storage.create_exclusive(path, bytes) {
            Ok(()) | Err(StorageFailure::AlreadyExists) => {}
            Err(error) => return Err(HostedWitnessError::Storage(error)),
        }
        self.expect_exact(path, bytes)?;
        self.storage
            .sync_dir(&path.parent())
            .map_err(HostedWitnessError::Storage)
    }

    fn expect_exact(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), HostedWitnessError> {
        let actual = read_object(&mut self.storage, path, bytes.len().saturating_add(1))
            .map_err(HostedWitnessError::Storage)?
            .ok_or(HostedWitnessError::Storage(StorageFailure::Corrupted))?;
        if actual == bytes {
            Ok(())
        } else {
            Err(HostedWitnessError::ForkHaltEvidence)
        }
    }

    fn read_receipt(
        &mut self,
        request_digest: [u8; 48],
        expected_receipt_digest: [u8; 48],
    ) -> Result<HostedWitnessReceipt, HostedWitnessError> {
        let path = self.paths.receipt_path(request_digest)?;
        let bytes = read_object(&mut self.storage, &path, MAX_RECEIPT_BYTES)
            .map_err(HostedWitnessError::Storage)?
            .ok_or(HostedWitnessError::Storage(StorageFailure::Corrupted))?;
        if sha384(&bytes) != expected_receipt_digest {
            return Err(HostedWitnessError::ForkHaltEvidence);
        }
        let receipt =
            HostedWitnessReceipt::decode_vec(&bytes).map_err(HostedWitnessError::ReceiptCodec)?;
        if receipt.receipt_digest != expected_receipt_digest {
            return Err(HostedWitnessError::ForkHaltEvidence);
        }
        Ok(receipt)
    }
}

fn publish_conflict(error: StorageFailure) -> HostedWitnessError {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => HostedWitnessError::PublishConflict(error),
        other => HostedWitnessError::Storage(other),
    }
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, StorageFailure> {
    use crate::storage::{read_bounded_object, BoundedReadError, BoundedReadOptions};
    let mut options = BoundedReadOptions::new(8192, Some(limit));
    options.clamp_to_adapter_max = true;
    options.stop_on_short_read = true;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(Some(output.bytes)),
        Err(BoundedReadError::NotFoundAtStart) => Ok(None),
        Err(BoundedReadError::NotFoundMidRead) => Err(StorageFailure::NotFound),
        Err(BoundedReadError::ZeroReadBound | BoundedReadError::OffsetOverflow { .. }) => {
            Err(StorageFailure::BoundsExceeded)
        }
        Err(
            BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(StorageFailure::Corrupted),
        Err(BoundedReadError::Storage(error)) => Err(error),
    }
}
