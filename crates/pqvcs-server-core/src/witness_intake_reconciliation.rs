//! Durable witness/intake reconciliation for a monitor client (M4 task 4.33).
//!
//! The client consumes only facts whose signatures, inclusion proofs,
//! consistency proofs, contiguous publication suffixes and monitor-response
//! pins have already been verified by their owning modules.  Its own security
//! invariant is reconciliation: the obligation clock, complete-pair clock and
//! live-check clock are independent inputs and one can never refresh another.
//!
//! Witness gossip is accumulated by distinct roster operator and immutable
//! evidence object.  Replaying the same object is inert, while independently
//! gossiped objects for the same exact head combine into one quorum.  The
//! client explicitly checks both the chain link between successive witness
//! quorums and the intersection between the newest witness quorum and the
//! live intake-check quorum.  Both intersections must contain at least
//! `fault_f + 1` operators before a protected write can be affirmative.
//!
//! Historical verification is intentionally separate from write freshness.
//! A retained historical head can be verified whenever its own quorum and
//! chain link are sufficient, even when no current check quorum exists or the
//! current clocks are stale.  Protected writes use the opposite rule: every
//! relevant dimension must be affirmative, and `Unknown` refuses the write.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::StorageFailure;
use crate::publication_pair::PublicationClockPins;
use crate::rec_codec::TypedId;
use crate::roster_transition::VerifiedRosterEpoch;
use crate::storage::{
    read_bounded_object, BoundedReadError, BoundedReadOptions, PublishMode, PublishReceipt,
    StorageFs, StoragePath,
};
use crate::time::TimeIntervalMs;

pub use pqvcs_wire::witness_intake_reconciliation::*;

/// Storage object layout for one reconciliation client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationPaths {
    state: StoragePath,
}

impl ReconciliationPaths {
    /// Creates a non-root state path configuration.
    pub fn new(state: StoragePath) -> Result<Self, ReconciliationError> {
        if state.is_root() {
            return Err(ReconciliationError::InvalidConfig("paths"));
        }
        Ok(Self { state })
    }

    /// Mutable compare-and-published state object.
    pub const fn state(&self) -> &StoragePath {
        &self.state
    }
}

/// One independently gossiped witness object for an exact pair head.
///
/// `evidence_id` is the native object ID of the exact gossip/evidence bytes.
/// The caller must have verified that `operator` signed or otherwise
/// authenticated those bytes for `head` in the pinned domain, origin, roster
/// and epoch.  This module uses the ID only for exact replay/conflict
/// reconciliation; it does not treat the ID itself as a signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessGossip {
    /// Authority domain carried by the evidence.
    pub domain: [u8; 16],
    /// Exact publication origin carried by the evidence.
    pub origin: Vec<u8>,
    /// Exact roster digest carried by the evidence.
    pub roster_hash: [u8; 48],
    /// Exact roster epoch carried by the evidence.
    pub roster_epoch: u64,
    /// Distinct roster operator that produced this evidence.
    pub operator: [u8; 16],
    /// Immutable native object ID of the exact evidence bytes.
    pub evidence_id: TypedId,
    /// Exact witnessed complete-pair head.
    pub head: WitnessedPairHead,
}

/// Outcome of one witness gossip object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WitnessGossipOutcome {
    /// New independent evidence was retained.
    Stored,
    /// The same immutable evidence object and binding replayed; nothing refreshed.
    Replayed,
}

/// Result of one witness gossip observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessGossipReport {
    /// Mutation outcome.
    pub outcome: WitnessGossipOutcome,
    /// Distinct operators now accumulated for the exact head.
    pub operator_count: u64,
    /// Whether the exact head now has quorum.
    pub quorum_met: bool,
    /// Chain-link status after the observation.
    pub link_status: QuorumLinkStatus,
}

/// Caller-verified complete-pair clock observation.
///
/// `clocks` must come from publication recovery inspection of a complete
/// adjacent pair.  A reserved pair, lone anchor leaf, missing dependent leaf
/// or replayed old advertised head is not eligible input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairClockObservation {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Exact publication origin.
    pub origin: Vec<u8>,
    /// Exact roster digest.
    pub roster_hash: [u8; 48],
    /// Exact roster epoch.
    pub roster_epoch: u64,
    /// Witnessed head whose complete pair supplied the clocks.
    pub head: TypedId,
    /// Complete-pair clock pins.
    pub clocks: PublicationClockPins,
}

/// Generic outcome for idempotent pair/obligation/check mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReconciliationMutationOutcome {
    /// New or newly combined evidence advanced the independent clock/state.
    Recorded,
    /// Byte-identical replay was inert.
    Replayed,
    /// Older evidence was already superseded and was ignored.
    Superseded,
}

/// Why historical verification remains unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoricalUnknownReason {
    /// The exact head is not retained.
    UnknownHead,
    /// Independent gossip has not reached quorum.
    QuorumNotMet,
    /// The link to the preceding witness quorum is not yet sufficient.
    InsufficientIntersection,
}

/// Historical verification result for one exact publication head.
///
/// This result deliberately has no freshness or live-check dimension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalVerification {
    /// Whether the exact historical head is verified.
    pub verified: bool,
    /// Exact head, when retained.
    pub head: Option<WitnessedPairHead>,
    /// Distinct operators accumulated for the head.
    pub operator_count: u64,
    /// Intersection with the preceding quorum-established head, when applicable.
    pub chain_intersection_size: Option<u64>,
    /// Why verification is unknown, when it is unknown.
    pub unknown_reason: Option<HistoricalUnknownReason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingState {
    receipt: PublishReceipt,
    candidate: DurableState,
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, ReconciliationError> {
    let mut options = BoundedReadOptions::new(8192, Some(MAX_STATE_BYTES));
    options.clamp_to_adapter_max = true;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(output.bytes),
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            Err(StorageFailure::NotFound.into())
        }
        Err(
            BoundedReadError::ZeroReadBound
            | BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::OffsetOverflow { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(ReconciliationError::Malformed("stateRead")),
        Err(BoundedReadError::Storage(error)) => Err(error.into()),
    }
}

/// Durable witness/intake reconciliation client.
#[derive(Debug)]
pub struct WitnessIntakeReconciliation<S> {
    storage: S,
    paths: ReconciliationPaths,
    pin: WitnessIntakeReconciliationPin,
    state_head: Option<PublishReceipt>,
    pending_state: Option<PendingState>,
    heads: Vec<HeadEvidence>,
    pair_clock: Option<PairClock>,
    obligations: BTreeMap<ObligationKey, ObligationRecord>,
    obligation_clock: Option<ObligationClock>,
    check_clock: Option<CheckClock>,
}

impl<S: StorageFs> WitnessIntakeReconciliation<S> {
    /// Bootstraps a cold client. No clock or quorum is invented, so protected writes start refused.
    pub fn bootstrap(
        mut storage: S,
        paths: ReconciliationPaths,
        pin: WitnessIntakeReconciliationPin,
    ) -> Result<Self, ReconciliationError> {
        pin.validate()?;
        let state = DurableState {
            pin: pin.clone(),
            heads: Vec::new(),
            pair_clock: None,
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: None,
        };
        let receipt = storage.publish(paths.state(), &state.encode()?, PublishMode::NoReplace)?;
        storage.sync_dir(&paths.state().parent())?;
        Ok(Self {
            storage,
            paths,
            pin,
            state_head: Some(receipt),
            pending_state: None,
            heads: Vec::new(),
            pair_clock: None,
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: None,
        })
    }

    /// Opens and validates the complete durable reconciliation state.
    pub fn open(
        mut storage: S,
        paths: ReconciliationPaths,
        pin: WitnessIntakeReconciliationPin,
    ) -> Result<Self, ReconciliationError> {
        pin.validate()?;
        let metadata = storage.stat(paths.state())?;
        let bytes = read_object(&mut storage, paths.state())?;
        let after_read = storage.stat(paths.state())?;
        if after_read.generation != metadata.generation || after_read.fence != metadata.fence {
            return Err(ReconciliationError::Conflict("stateGeneration"));
        }
        let state = DurableState::decode(&bytes)?;
        if state.pin != pin {
            return Err(ReconciliationError::Conflict("pin"));
        }
        storage.sync_dir(&paths.state().parent())?;
        Ok(Self {
            storage,
            paths,
            pin,
            state_head: Some(PublishReceipt {
                generation: metadata.generation,
                fence: metadata.fence,
            }),
            pending_state: None,
            heads: state.heads,
            pair_clock: state.pair_clock,
            obligations: state.obligations,
            obligation_clock: state.obligation_clock,
            check_clock: state.check_clock,
        })
    }

    /// Borrows storage mutably for deterministic fault injection.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the client and returns its storage adapter.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Current complete-pair clock, independently tracked from witness and check evidence.
    pub const fn pair_clock(&self) -> Option<&PairClock> {
        self.pair_clock.as_ref()
    }

    /// Current obligation coverage watermark, independently tracked from pair and check evidence.
    pub const fn obligation_clock(&self) -> Option<(&u64, &TypedId)> {
        match &self.obligation_clock {
            Some(clock) => Some((&clock.covered_through_ms, &clock.covering_head)),
            None => None,
        }
    }

    /// Current live monitor-check quorum clock.
    pub fn check_clock(&self) -> Option<&MonitorCheckQuorum> {
        self.check_clock.as_ref().map(|clock| &clock.quorum)
    }

    /// Number of unresolved intake obligations.
    pub fn uncovered_obligation_count(&self) -> usize {
        self.obligations
            .values()
            .filter(|record| record.coverage.is_none())
            .count()
    }

    /// Rotates the witness roster pin to a verified successor epoch.
    ///
    /// Operator identities and quorum shape must be unchanged, as enforced for
    /// the roster lineage by `VerifiedRosterEpoch`. Retained historical head
    /// evidence, obligation records, obligation coverage and the complete-pair
    /// clock carry forward because they are facts about exact native heads. The
    /// live monitor-check clock does not carry forward: it names the old roster
    /// digest and epoch, so a fresh successor-epoch check quorum is required
    /// before any protected write can become affirmative. Repeating the same
    /// verified rotation is inert; a gap, rollback, changed shape or changed
    /// operator set is refused without mutation.
    pub fn rotate_witness_roster(
        &mut self,
        verified: &VerifiedRosterEpoch,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        let roster = verified.roster();
        if self.pin.roster_epoch == roster.epoch && self.pin.roster_hash == verified.roster_digest()
        {
            return Ok(ReconciliationMutationOutcome::Replayed);
        }
        let expected_epoch = self
            .pin
            .roster_epoch
            .checked_add(1)
            .ok_or(ReconciliationError::Malformed("rosterEpochOverflow"))?;
        let operators: Vec<[u8; 16]> = roster
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect();
        if roster.epoch != expected_epoch
            || roster.origin != self.pin.origin
            || roster.q != self.pin.quorum_q
            || roster.f != self.pin.fault_f
            || operators != self.pin.roster_operators
        {
            return Err(ReconciliationError::ScopeMismatch);
        }
        let mut next_pin = self.pin.clone();
        next_pin.roster_hash = verified.roster_digest();
        next_pin.roster_epoch = roster.epoch;
        let mut candidate = self.current_state();
        candidate.pin = next_pin.clone();
        candidate.check_clock = None;
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        self.pin = next_pin;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Records one independently gossiped witness evidence object.
    ///
    /// The same immutable evidence ID replays inertly.  Independent objects for
    /// the same exact head combine by distinct roster operator, including when
    /// they arrive out of order or through different gossip paths.  A different
    /// head shape at an existing heartbeat serial is a conflict and leaves the
    /// durable state unchanged.
    pub fn observe_witness_gossip(
        &mut self,
        gossip: &WitnessGossip,
    ) -> Result<WitnessGossipReport, ReconciliationError> {
        self.finish_pending_state()?;
        self.validate_gossip_scope(gossip)?;
        gossip.head.validate_shape(&self.pin)?;
        validate_native_id(&self.pin, &gossip.evidence_id)?;
        if !self.pin.has_operator(&gossip.operator) {
            return Err(ReconciliationError::UnknownOperator);
        }

        if let Some((other_head, other_operator)) = self.find_evidence(&gossip.evidence_id) {
            if other_head == gossip.head.head && other_operator == gossip.operator {
                let index = self
                    .head_index_by_id(&gossip.head.head)
                    .ok_or(ReconciliationError::Conflict("evidenceIndex"))?;
                let operators = &self
                    .heads
                    .get(index)
                    .ok_or(ReconciliationError::Conflict("evidenceIndex"))?
                    .operators;
                return Ok(WitnessGossipReport {
                    outcome: WitnessGossipOutcome::Replayed,
                    operator_count: u64::try_from(operators.len()).unwrap_or(u64::MAX),
                    quorum_met: self.pin.quorum_size(operators),
                    link_status: self.link_status_for_index(index),
                });
            }
            return Err(ReconciliationError::Conflict("gossipEvidence"));
        }

        let mut candidate = self.current_state();
        let index = match candidate.heads.binary_search_by(|evidence| {
            evidence
                .head
                .heartbeat_serial
                .cmp(&gossip.head.heartbeat_serial)
        }) {
            Ok(index) => index,
            Err(index) => {
                if candidate.heads.len() >= MAX_TRACKED_HEADS {
                    return Err(ReconciliationError::WitnessCapacity);
                }
                let evidence = HeadEvidence {
                    head: gossip.head.clone(),
                    operators: BTreeSet::new(),
                    evidence: BTreeMap::new(),
                };
                candidate.heads.insert(index, evidence);
                index
            }
        };
        let Some(evidence) = candidate.heads.get_mut(index) else {
            return Err(ReconciliationError::Conflict("headIndex"));
        };
        if evidence.head != gossip.head {
            return Err(ReconciliationError::ConflictingHead);
        }
        if evidence.evidence.len() >= MAX_GOSSIP_EVIDENCE_PER_HEAD {
            return Err(ReconciliationError::WitnessCapacity);
        }
        evidence.operators.insert(gossip.operator);
        evidence
            .evidence
            .insert(gossip.evidence_id.clone(), gossip.operator);
        validate_head_sequence(&candidate.heads)?;
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;

        let index = self
            .head_index_by_id(&gossip.head.head)
            .ok_or(ReconciliationError::Conflict("headIndex"))?;
        let operators = &self
            .heads
            .get(index)
            .ok_or(ReconciliationError::Conflict("headIndex"))?
            .operators;
        Ok(WitnessGossipReport {
            outcome: WitnessGossipOutcome::Stored,
            operator_count: u64::try_from(operators.len()).unwrap_or(u64::MAX),
            quorum_met: self.pin.quorum_size(operators),
            link_status: self.link_status_for_index(index),
        })
    }

    /// Records complete-pair clocks supplied by publication recovery inspection.
    ///
    /// The input must exact-match a retained witnessed complete-pair head.  This
    /// clock does not advance merely because witness gossip exists, and witness
    /// gossip is not refreshed merely because the pair clock advances.
    pub fn observe_pair_clock(
        &mut self,
        observation: &PairClockObservation,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        self.validate_pair_scope(observation)?;
        let clock = self.decode_pair_clock_observation(observation)?;
        if let Some(current) = &self.pair_clock {
            if *current == clock {
                return Ok(ReconciliationMutationOutcome::Replayed);
            }
            if clock.heartbeat_serial < current.heartbeat_serial {
                return Ok(ReconciliationMutationOutcome::Superseded);
            }
            if clock.heartbeat_serial == current.heartbeat_serial {
                return Err(ReconciliationError::PairClockMismatch);
            }
        }
        let mut candidate = self.current_state();
        candidate.pair_clock = Some(clock);
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Records a verified intake-ticket obligation without touching pair/check clocks.
    pub fn observe_obligation(
        &mut self,
        obligation: &IntakeObligation,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        validate_obligation(&self.pin, obligation)?;
        let key = ObligationKey::of(obligation);
        if let Some(existing) = self.obligations.get(&key) {
            if existing.obligation == *obligation {
                return Ok(ReconciliationMutationOutcome::Replayed);
            }
            return Err(ReconciliationError::ObligationConflict);
        }
        if self.obligations.len() >= MAX_TRACKED_OBLIGATIONS {
            return Err(ReconciliationError::ObligationCapacity);
        }
        let mut candidate = self.current_state();
        candidate.obligations.insert(
            key,
            ObligationRecord {
                obligation: obligation.clone(),
                coverage: None,
            },
        );
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Marks one verified obligation covered and advances only the obligation clock.
    ///
    /// Coverage must reach the end of the obligation's first independent
    /// observation and must be backed by a complete-pair clock at or beyond the
    /// covering head.  Witness gossip alone cannot retire the obligation.
    pub fn cover_obligation(
        &mut self,
        coverage: &ObligationCoverage,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        if coverage.domain != self.pin.domain || coverage.account != self.pin.account {
            return Err(ReconciliationError::ScopeMismatch);
        }
        validate_native_id(&self.pin, &coverage.covering_head)?;
        let key = ObligationKey {
            account: coverage.account,
            serial: coverage.serial,
        };
        let Some(existing) = self.obligations.get(&key) else {
            return Err(ReconciliationError::UnknownObligation);
        };
        if let Some(current) = &existing.coverage {
            if *current == *coverage {
                return Ok(ReconciliationMutationOutcome::Replayed);
            }
            return Err(ReconciliationError::ObligationConflict);
        }
        if coverage.covered_through_ms < existing.obligation.first_observation.end_ms() {
            return Err(ReconciliationError::InsufficientCoverage);
        }
        let Some(covering) = self
            .heads
            .iter()
            .find(|evidence| evidence.head.head == coverage.covering_head)
        else {
            return Err(ReconciliationError::UnknownWitnessedHead);
        };
        let Some(pair_clock) = &self.pair_clock else {
            return Err(ReconciliationError::InsufficientCoverage);
        };
        let covering_index = self
            .head_index_by_id(&coverage.covering_head)
            .ok_or(ReconciliationError::UnknownWitnessedHead)?;
        if !matches!(
            self.link_status_for_index(covering_index),
            QuorumLinkStatus::ChainRoot | QuorumLinkStatus::Linked
        ) {
            return Err(ReconciliationError::InsufficientCoverage);
        }
        if covering.head.covered_through_ms != coverage.covered_through_ms
            || pair_clock.heartbeat_serial < covering.head.heartbeat_serial
            || pair_clock.covered_through_ms < coverage.covered_through_ms
        {
            return Err(ReconciliationError::InsufficientCoverage);
        }

        let mut candidate = self.current_state();
        let Some(record) = candidate.obligations.get_mut(&key) else {
            return Err(ReconciliationError::UnknownObligation);
        };
        record.coverage = Some(coverage.clone());
        let advance = candidate
            .obligation_clock
            .as_ref()
            .is_none_or(|clock| coverage.covered_through_ms > clock.covered_through_ms);
        if advance {
            candidate.obligation_clock = Some(ObligationClock {
                covered_through_ms: coverage.covered_through_ms,
                covering_head: coverage.covering_head.clone(),
            });
        }
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Records or combines a write-enabling live monitor-check quorum.
    ///
    /// Exact replay is inert.  A later independently gathered quorum for the
    /// same challenge and interval unions operators without changing the check
    /// time.  A newer interval replaces the check clock; an older interval is
    /// superseded.  Conflicting exact-time evidence is refused before mutation.
    pub fn observe_check_quorum(
        &mut self,
        quorum: &MonitorCheckQuorum,
    ) -> Result<ReconciliationMutationOutcome, ReconciliationError> {
        self.finish_pending_state()?;
        validate_check(&self.pin, quorum)?;
        if let Some(current) = &self.check_clock {
            if current.quorum == *quorum {
                return Ok(ReconciliationMutationOutcome::Replayed);
            }
            let same_interval = current.quorum.interval == quorum.interval;
            let same_subject = current.quorum.note_digest32 == quorum.note_digest32
                && current.quorum.j_head == quorum.j_head
                && current.quorum.cut_size == quorum.cut_size
                && current.quorum.cut_root == quorum.cut_root
                && current.quorum.policy == quorum.policy;
            if same_interval && !same_subject {
                return Err(ReconciliationError::ConflictingCheck);
            }
            if same_interval && !current.quorum.operators.is_superset(&quorum.operators) {
                let mut candidate = self.current_state();
                let mut combined = quorum.clone();
                combined
                    .operators
                    .extend(current.quorum.operators.iter().copied());
                candidate.check_clock = Some(CheckClock { quorum: combined });
                validate_persistent_relationships(&candidate)?;
                self.publish_candidate(candidate)?;
                return Ok(ReconciliationMutationOutcome::Recorded);
            }
            if quorum.interval.end_ms() < current.quorum.interval.end_ms()
                || (quorum.interval.end_ms() == current.quorum.interval.end_ms()
                    && quorum.interval.start_ms() <= current.quorum.interval.start_ms())
            {
                return Ok(ReconciliationMutationOutcome::Superseded);
            }
        }
        let mut candidate = self.current_state();
        candidate.check_clock = Some(CheckClock {
            quorum: quorum.clone(),
        });
        validate_persistent_relationships(&candidate)?;
        self.publish_candidate(candidate)?;
        Ok(ReconciliationMutationOutcome::Recorded)
    }

    /// Verifies one retained exact historical head without consulting current freshness.
    ///
    /// This method is deliberately available when the live-check clock is absent,
    /// stale or unknown.  It is evidence about history, not permission to write.
    pub fn verify_historical(&self, head: &TypedId) -> HistoricalVerification {
        let Some(index) = self.head_index_by_id(head) else {
            return HistoricalVerification {
                verified: false,
                head: None,
                operator_count: 0,
                chain_intersection_size: None,
                unknown_reason: Some(HistoricalUnknownReason::UnknownHead),
            };
        };
        let evidence = match self.heads.get(index) {
            Some(evidence) => evidence,
            None => {
                return HistoricalVerification {
                    verified: false,
                    head: None,
                    operator_count: 0,
                    chain_intersection_size: None,
                    unknown_reason: Some(HistoricalUnknownReason::UnknownHead),
                };
            }
        };
        let operator_count = u64::try_from(evidence.operators.len()).unwrap_or(u64::MAX);
        if !self.pin.quorum_size(&evidence.operators) {
            return HistoricalVerification {
                verified: false,
                head: Some(evidence.head.clone()),
                operator_count,
                chain_intersection_size: None,
                unknown_reason: Some(HistoricalUnknownReason::QuorumNotMet),
            };
        }
        let (status, intersection) = self.link_status_and_intersection(index);
        let verified = matches!(
            status,
            QuorumLinkStatus::ChainRoot | QuorumLinkStatus::Linked
        );
        HistoricalVerification {
            verified,
            head: Some(evidence.head.clone()),
            operator_count,
            chain_intersection_size: intersection,
            unknown_reason: (!verified)
                .then_some(HistoricalUnknownReason::InsufficientIntersection),
        }
    }

    /// Evaluates whether a protected write is allowed at the caller-supplied
    /// logical time interval.
    ///
    /// No clock is allowed to substitute for another: a fresh check does not
    /// cover an obligation, a complete pair does not prove a live intake quorum,
    /// and a covered obligation does not refresh either time clock.  Unknown is
    /// refusal, never a partial grant.
    pub fn evaluate_protected_write(&self, now: TimeIntervalMs) -> ProtectedWriteEvaluation {
        self.current_state().evaluate_protected_write(now)
    }

    fn validate_gossip_scope(&self, gossip: &WitnessGossip) -> Result<(), ReconciliationError> {
        if gossip.domain != self.pin.domain
            || gossip.origin != self.pin.origin
            || gossip.roster_hash != self.pin.roster_hash
            || gossip.roster_epoch != self.pin.roster_epoch
        {
            return Err(ReconciliationError::ScopeMismatch);
        }
        Ok(())
    }

    fn validate_pair_scope(
        &self,
        observation: &PairClockObservation,
    ) -> Result<(), ReconciliationError> {
        if observation.domain != self.pin.domain
            || observation.origin != self.pin.origin
            || observation.roster_hash != self.pin.roster_hash
            || observation.roster_epoch != self.pin.roster_epoch
        {
            return Err(ReconciliationError::ScopeMismatch);
        }
        Ok(())
    }

    fn decode_pair_clock_observation(
        &self,
        observation: &PairClockObservation,
    ) -> Result<PairClock, ReconciliationError> {
        validate_native_id(&self.pin, &observation.head)?;
        let Some(evidence) = self
            .heads
            .iter()
            .find(|evidence| evidence.head.head == observation.head)
        else {
            return Err(ReconciliationError::UnknownWitnessedHead);
        };
        let clocks = &observation.clocks;
        let (Some(checkpoint_ms), Some(heartbeat_serial)) =
            (clocks.checkpoint_ms, clocks.heartbeat_serial)
        else {
            return Err(ReconciliationError::IncompletePairClock);
        };
        if clocks.complete_tree_root.len() != SHA256_ROOT_BYTES {
            return Err(ReconciliationError::Malformed("pairRoot"));
        }
        let mut complete_tree_root = [0u8; SHA256_ROOT_BYTES];
        complete_tree_root.copy_from_slice(&clocks.complete_tree_root);
        let clock = PairClock {
            head: observation.head.clone(),
            complete_tree_size: clocks.complete_tree_size,
            complete_tree_root,
            covered_through_ms: clocks.covered_through_ms,
            checkpoint_ms,
            heartbeat_serial,
            next_idle_tick_ms: clocks.next_idle_tick_ms,
        };
        if !validate_clock_matches_head(&evidence.head, &clock) {
            return Err(ReconciliationError::PairClockMismatch);
        }
        if let Some(current) = &self.pair_clock {
            if heartbeat_serial > current.heartbeat_serial
                && clock.covered_through_ms < current.covered_through_ms
            {
                return Err(ReconciliationError::PairClockMismatch);
            }
            if clock.next_idle_tick_ms < current.next_idle_tick_ms {
                return Err(ReconciliationError::PairClockMismatch);
            }
        }
        Ok(clock)
    }

    fn find_evidence(&self, evidence_id: &TypedId) -> Option<(TypedId, [u8; 16])> {
        for evidence in &self.heads {
            if let Some(operator) = evidence.evidence.get(evidence_id) {
                return Some((evidence.head.head.clone(), *operator));
            }
        }
        None
    }

    fn head_index_by_id(&self, head: &TypedId) -> Option<usize> {
        self.heads
            .iter()
            .position(|evidence| evidence.head.head == *head)
    }

    fn quorum_head_indices(&self) -> Vec<usize> {
        self.heads
            .iter()
            .enumerate()
            .filter(|(_, evidence)| self.pin.quorum_size(&evidence.operators))
            .map(|(index, _)| index)
            .collect()
    }

    fn link_status_and_intersection(&self, index: usize) -> (QuorumLinkStatus, Option<u64>) {
        let Some(evidence) = self.heads.get(index) else {
            return (QuorumLinkStatus::QuorumNotMet, None);
        };
        if !self.pin.quorum_size(&evidence.operators) {
            return (QuorumLinkStatus::QuorumNotMet, None);
        }
        let quorum_indices = self.quorum_head_indices();
        let Some(position) = quorum_indices
            .iter()
            .position(|candidate| *candidate == index)
        else {
            return (QuorumLinkStatus::QuorumNotMet, None);
        };
        if position == 0 {
            return (QuorumLinkStatus::ChainRoot, None);
        }
        let Some(previous_index) = quorum_indices.get(position.saturating_sub(1)) else {
            return (QuorumLinkStatus::QuorumNotMet, None);
        };
        let Some(previous) = self.heads.get(*previous_index) else {
            return (QuorumLinkStatus::QuorumNotMet, None);
        };
        let intersection = quorum_intersection_size(&previous.operators, &evidence.operators);
        if intersection >= self.pin.required_intersection() {
            (QuorumLinkStatus::Linked, Some(intersection))
        } else {
            (
                QuorumLinkStatus::InsufficientIntersection,
                Some(intersection),
            )
        }
    }

    fn link_status_for_index(&self, index: usize) -> QuorumLinkStatus {
        self.link_status_and_intersection(index).0
    }

    fn current_state(&self) -> DurableState {
        DurableState {
            pin: self.pin.clone(),
            heads: self.heads.clone(),
            pair_clock: self.pair_clock.clone(),
            obligations: self.obligations.clone(),
            obligation_clock: self.obligation_clock.clone(),
            check_clock: self.check_clock.clone(),
        }
    }

    fn commit_state(&mut self, state: DurableState) {
        self.heads = state.heads;
        self.pair_clock = state.pair_clock;
        self.obligations = state.obligations;
        self.obligation_clock = state.obligation_clock;
        self.check_clock = state.check_clock;
    }

    fn finish_pending_state(&mut self) -> Result<(), ReconciliationError> {
        let Some(pending) = self.pending_state.clone() else {
            return Ok(());
        };
        let metadata = self.storage.stat(self.paths.state())?;
        if metadata.generation != pending.receipt.generation
            || metadata.fence != pending.receipt.fence
        {
            return Err(ReconciliationError::Conflict("pendingState"));
        }
        let stored = read_object(&mut self.storage, self.paths.state())?;
        if stored != pending.candidate.encode()? {
            return Err(ReconciliationError::Conflict("pendingState"));
        }
        self.storage.sync_dir(&self.paths.state().parent())?;
        self.state_head = Some(pending.receipt);
        self.commit_state(pending.candidate);
        self.pending_state = None;
        Ok(())
    }

    fn publish_candidate(&mut self, candidate: DurableState) -> Result<(), ReconciliationError> {
        if let Some(pending) = &self.pending_state {
            if pending.candidate != candidate {
                return Err(ReconciliationError::Conflict("pendingState"));
            }
        }
        if self.pending_state.is_some() {
            return self.finish_pending_state();
        }
        let current = self.current_state();
        if self.state_head.is_some() && candidate == current {
            return Ok(());
        }
        let bytes = candidate.encode()?;
        let mode = match self.state_head {
            Some(head) => PublishMode::ReplaceExpected {
                generation: head.generation,
                fence: head.fence,
            },
            None => PublishMode::NoReplace,
        };
        let receipt = self.storage.publish(self.paths.state(), &bytes, mode)?;
        self.pending_state = Some(PendingState { receipt, candidate });
        self.finish_pending_state()
    }
}

fn validate_head_sequence(heads: &[HeadEvidence]) -> Result<(), ReconciliationError> {
    for pair in heads.windows(2) {
        let Some(prior) = pair.first() else {
            continue;
        };
        let Some(next) = pair.get(1) else {
            continue;
        };
        if next.head.heartbeat_serial <= prior.head.heartbeat_serial
            || next.head.anchor_position <= prior.head.anchor_position
            || next.head.dependent_position <= prior.head.dependent_position
            || next.head.publication_size <= prior.head.publication_size
            || next.head.native_size < prior.head.native_size
            || (next.head.native_size == prior.head.native_size
                && next.head.native_root != prior.head.native_root)
            || next.head.checkpoint_ms < prior.head.checkpoint_ms
            || next.head.covered_through_ms < prior.head.covered_through_ms
        {
            return Err(ReconciliationError::NonMonotonicHead);
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::rec_codec::HashAlg;
    use crate::storage::{PublishMode, PublishReceipt, StorageObjectMetadata};

    struct NoStorage;

    impl StorageFs for NoStorage {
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
            Err(StorageFailure::AlreadyExists)
        }

        fn publish(
            &mut self,
            _path: &StoragePath,
            _bytes: &[u8],
            _mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            Err(StorageFailure::Corrupted)
        }

        fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    fn interval(lo: u64, hi: u64) -> TimeIntervalMs {
        TimeIntervalMs::new(lo, hi).expect("test interval")
    }

    fn id(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        }
    }

    fn test_pin() -> WitnessIntakeReconciliationPin {
        WitnessIntakeReconciliationPin {
            domain: [0xd0; 16],
            account: [0xa0; 16],
            origin: b"authority.example/private-c2sp".to_vec(),
            roster_hash: [0x44; 48],
            roster_epoch: 7,
            roster_operators: vec![[1; 16], [2; 16], [3; 16], [4; 16]],
            quorum_q: 3,
            fault_f: 1,
            native_hash: HashAlg::Sha384,
            pair_max_age_ms: 100,
            check_max_age_ms: 50,
        }
    }

    fn head(serial: u64, fill: u8) -> WitnessedPairHead {
        let anchor_position = serial.saturating_sub(1).saturating_mul(2);
        let dependent_position = anchor_position.saturating_add(1);
        let checkpoint_ms = serial.saturating_mul(1_000);
        WitnessedPairHead {
            head: id(fill),
            heartbeat_serial: serial,
            publication_size: dependent_position.saturating_add(1),
            publication_root: [fill; 32],
            publication_note_digest32: [fill.wrapping_add(9); 32],
            native_size: serial.saturating_mul(10),
            native_root: id(fill.wrapping_add(1)),
            anchor_position,
            anchor_payload: id(fill.wrapping_add(2)),
            dependent_position,
            dependent_payload: id(fill.wrapping_add(3)),
            checkpoint_ms,
            covered_through_ms: checkpoint_ms.saturating_sub(10),
        }
    }

    fn operators(count: usize) -> BTreeSet<[u8; 16]> {
        test_pin()
            .roster_operators
            .into_iter()
            .take(count)
            .collect()
    }

    fn pair_clock(head: &WitnessedPairHead) -> PairClock {
        PairClock {
            head: head.head.clone(),
            complete_tree_size: head.publication_size,
            complete_tree_root: head.publication_root,
            covered_through_ms: head.covered_through_ms,
            checkpoint_ms: head.checkpoint_ms,
            heartbeat_serial: head.heartbeat_serial,
            next_idle_tick_ms: 60_000,
        }
    }

    fn check_for(head: &WitnessedPairHead) -> MonitorCheckQuorum {
        MonitorCheckQuorum {
            domain: [0xd0; 16],
            account: [0xa0; 16],
            origin: b"authority.example/private-c2sp".to_vec(),
            roster_hash: [0x44; 48],
            roster_epoch: 7,
            note_digest32: head.publication_note_digest32,
            j_head: id(0x70),
            cut_size: head.native_size,
            cut_root: head.native_root.clone(),
            policy: id(0x71),
            interval: interval(980, 990),
            operators: operators(3),
        }
    }

    fn evidence(head: &WitnessedPairHead) -> HeadEvidence {
        let mut objects = BTreeMap::new();
        for operator in operators(3) {
            objects.insert(id(operator[0].wrapping_add(0x20)), operator);
        }
        HeadEvidence {
            head: head.clone(),
            operators: operators(3),
            evidence: objects,
        }
    }

    fn obligation() -> IntakeObligation {
        IntakeObligation {
            domain: [0xd0; 16],
            account: [0xa0; 16],
            lineage: [0xbb; 16],
            serial: 3,
            stop_payload: id(0x51),
            issue_j_head: id(0x52),
            policy: id(0x53),
            first_observation: interval(950, 960),
            coverage_deadline_ms: 2_000,
        }
    }

    fn coverage(head: &WitnessedPairHead) -> ObligationCoverage {
        ObligationCoverage {
            domain: [0xd0; 16],
            account: [0xa0; 16],
            serial: 3,
            covering_head: head.head.clone(),
            covered_through_ms: head.covered_through_ms,
        }
    }

    fn empty_state() -> DurableState {
        DurableState {
            pin: test_pin(),
            heads: Vec::new(),
            pair_clock: None,
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: None,
        }
    }

    fn populated_state() -> DurableState {
        let head = head(1, 0x31);
        let mut obligations = BTreeMap::new();
        let obligation = obligation();
        obligations.insert(
            ObligationKey::of(&obligation),
            ObligationRecord {
                obligation,
                coverage: Some(coverage(&head)),
            },
        );
        DurableState {
            pin: test_pin(),
            heads: vec![evidence(&head)],
            pair_clock: Some(pair_clock(&head)),
            obligations,
            obligation_clock: Some(ObligationClock {
                covered_through_ms: head.covered_through_ms,
                covering_head: head.head.clone(),
            }),
            check_clock: Some(CheckClock {
                quorum: check_for(&head),
            }),
        }
    }

    pub(crate) fn affirmative_state_bytes() -> Vec<u8> {
        populated_state().encode().expect("encode populated")
    }

    #[test]
    fn durable_state_round_trips_empty_and_populated_forms() {
        let empty = empty_state();
        let encoded = empty.encode().expect("encode empty");
        assert_eq!(DurableState::decode(&encoded).expect("decode empty"), empty);

        let populated = populated_state();
        let encoded = populated.encode().expect("encode populated");
        assert_eq!(
            DurableState::decode(&encoded).expect("decode populated"),
            populated
        );
    }

    #[test]
    fn pin_validation_enforces_exact_quorum_intersection_shape() {
        let mut pin = test_pin();
        pin.quorum_q = 2;
        assert_eq!(
            pin.validate(),
            Err(ReconciliationError::InvalidConfig("quorumIntersection"))
        );

        let mut pin = test_pin();
        pin.fault_f = pin.quorum_q;
        assert_eq!(
            pin.validate(),
            Err(ReconciliationError::InvalidConfig("faults"))
        );

        let mut pin = test_pin();
        pin.roster_operators.push([4; 16]);
        assert_eq!(
            pin.validate(),
            Err(ReconciliationError::InvalidConfig("rosterOperators"))
        );
    }

    #[test]
    fn witnessed_head_shape_requires_adjacent_pair_and_bounded_coverage() {
        let pin = test_pin();
        let mut bad = head(1, 0x40);
        bad.dependent_position = bad.anchor_position;
        assert_eq!(
            bad.validate_shape(&pin),
            Err(ReconciliationError::Malformed("pairPositions"))
        );

        let mut bad = head(1, 0x40);
        bad.covered_through_ms = bad.checkpoint_ms.saturating_add(1);
        assert_eq!(
            bad.validate_shape(&pin),
            Err(ReconciliationError::Malformed("coverage"))
        );

        let mut bad = head(1, 0x40);
        bad.native_root.alg = HashAlg::Sha512;
        assert_eq!(
            bad.validate_shape(&pin),
            Err(ReconciliationError::NativeIdMismatch)
        );
    }

    #[test]
    fn clock_age_classification_uses_whole_uncertainty_interval() {
        assert_eq!(
            classify_point_age(interval(1_010, 1_020), 1_000, 100),
            ReconciliationClockStatus::Affirmative
        );
        assert_eq!(
            classify_point_age(interval(1_050, 1_150), 1_000, 100),
            ReconciliationClockStatus::Unknown
        );
        assert_eq!(
            classify_point_age(interval(1_101, 1_150), 1_000, 100),
            ReconciliationClockStatus::Stale
        );
        assert_eq!(
            classify_point_age(interval(900, 999), 1_000, 100),
            ReconciliationClockStatus::Unknown
        );

        let age = checked_age_interval(interval(1_010, 1_020), interval(980, 990))
            .expect("computable age");
        assert_eq!(age, interval(20, 40));
        assert_eq!(
            classify_age(age, 50),
            ReconciliationClockStatus::Affirmative
        );
        assert_eq!(classify_age(age, 30), ReconciliationClockStatus::Unknown);
        assert_eq!(classify_age(age, 10), ReconciliationClockStatus::Stale);
    }

    #[test]
    fn historical_verification_ignores_live_check_absence() {
        let head = head(1, 0x61);
        let client = WitnessIntakeReconciliation {
            storage: NoStorage,
            paths: ReconciliationPaths::new(StoragePath::parse(b"x").expect("path"))
                .expect("paths"),
            pin: test_pin(),
            state_head: None,
            pending_state: None,
            heads: vec![evidence(&head)],
            pair_clock: None,
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: None,
        };
        let verification = client.verify_historical(&head.head);
        assert!(verification.verified);
        assert_eq!(verification.operator_count, 3);
        assert_eq!(verification.chain_intersection_size, None);

        let write = client.evaluate_protected_write(interval(1_010, 1_020));
        assert!(!write.write_allowed());
        assert!(write
            .refusals
            .contains(&ProtectedWriteRefusal::PairClockUnknown));
        assert!(write
            .refusals
            .contains(&ProtectedWriteRefusal::CheckClockUnknown));
    }

    #[test]
    fn write_evaluation_requires_exact_witness_pair_and_check_reconciliation() {
        let head = head(1, 0x62);
        let mut check = check_for(&head);
        check.note_digest32 = [0xee; 32];
        let client = WitnessIntakeReconciliation {
            storage: NoStorage,
            paths: ReconciliationPaths::new(StoragePath::parse(b"x").expect("path"))
                .expect("paths"),
            pin: test_pin(),
            state_head: None,
            pending_state: None,
            heads: vec![evidence(&head)],
            pair_clock: Some(pair_clock(&head)),
            obligations: BTreeMap::new(),
            obligation_clock: None,
            check_clock: Some(CheckClock { quorum: check }),
        };
        let evaluation = client.evaluate_protected_write(interval(1_010, 1_020));
        assert!(!evaluation.write_allowed());
        assert_eq!(
            evaluation.witness_check_intersection_size,
            Some(3),
            "operators still intersect even when exact evidence does not reconcile"
        );
        assert!(evaluation
            .refusals
            .contains(&ProtectedWriteRefusal::WitnessCheckMismatch));
    }
}
