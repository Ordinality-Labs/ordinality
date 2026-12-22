//! One-writer ordering of legal holds and redaction purge generations (task 5.16).
//!
//! This reducer composes decoded `legalhold/v1` and `redaction/v1` records in
//! the exact authority-journal order supplied by the regional writer. It does
//! not admit wire bytes, verify signatures, compute payload hashes, scan copy
//! inventories, or execute destructive storage operations. Those remain at the
//! authenticated server/storage boundary. In particular, this module adds no
//! destructive endpoint and enables no `redaction/v1` admission.
//!
//! The reducer owns ordering facts needed for legal-hold supremacy: exact
//! pre-state cuts and policy epochs, old-policy human authorization facts,
//! mechanical service/storage evidence facts, status digest chaining, exact
//! copy inventory, monotone hold union, release rechecks, and replacement
//! generation chaining. Feeding a journal prefix reconstructs the ordering
//! state as of that cut. Missing evidence is a refusal, never a success
//! assumption. Physical unlink execution, crash recovery and copy-service retry
//! mechanics remain with the storage/fence owner; this reducer only orders the
//! durable records and evidence facts they produce.

use std::collections::BTreeMap;
use std::fmt;

use crate::legal_hold::{HoldOp, LegalHold, OpenHolds};
use crate::redaction::{CopyRow, Redaction};
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::rec_codec::{RecordError, TypedId};

/// Exact regional scope whose records this sequencer may order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionalScope {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal.
    pub journal: [u8; 16],
    /// Repository log.
    pub repo: [u8; 16],
    /// Projection log carrying the region.
    pub target_log: [u8; 16],
    /// Region tag, in the validated wire syntax.
    pub region: Vec<u8>,
}

/// Exact server-established pre-state for one ordered event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventPrestate {
    /// Journal size/cut immediately before the event.
    pub journal_cut: u64,
    /// Policy epoch immediately before the event.
    pub policy_epoch: u64,
}

/// Caller-established facts for old-policy human authorization.
///
/// These booleans are evidence inputs, not authority inferred by this reducer.
/// The server authorization pipeline must establish them from the exact signed
/// proposal and independent approval material before supplying an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HumanAuthorizationFacts {
    /// The initiating human proposal was signed under the exact old policy.
    pub old_policy_proposal_signed: bool,
    /// The independent old-policy threshold was satisfied.
    pub independent_threshold_satisfied: bool,
    /// The proposer was excluded from the independent threshold.
    pub proposer_excluded_from_threshold: bool,
    /// The required authorizers were distinct eligible humans.
    pub distinct_eligible_humans: bool,
    /// The original proposer signed again where cancellation/replacement requires it.
    pub original_proposer_signed: bool,
}

impl HumanAuthorizationFacts {
    /// Constructs an input claiming every fact is satisfied.
    ///
    /// This constructor creates no evidence; it is only a convenience for a
    /// caller that has independently established every fact.
    pub const fn all_satisfied() -> Self {
        Self {
            old_policy_proposal_signed: true,
            independent_threshold_satisfied: true,
            proposer_excluded_from_threshold: true,
            distinct_eligible_humans: true,
            original_proposer_signed: true,
        }
    }

    fn base_satisfied(self) -> Result<(), LegalHoldOrderError> {
        if !self.old_policy_proposal_signed {
            return Err(LegalHoldOrderError::MissingHumanAuthorization(
                "oldPolicyProposal",
            ));
        }
        if !self.independent_threshold_satisfied {
            return Err(LegalHoldOrderError::MissingHumanAuthorization(
                "independentThreshold",
            ));
        }
        if !self.proposer_excluded_from_threshold {
            return Err(LegalHoldOrderError::MissingHumanAuthorization(
                "proposerExclusion",
            ));
        }
        if !self.distinct_eligible_humans {
            return Err(LegalHoldOrderError::MissingHumanAuthorization(
                "distinctHumans",
            ));
        }
        Ok(())
    }

    fn terminal_satisfied(self) -> Result<(), LegalHoldOrderError> {
        self.base_satisfied()?;
        if !self.original_proposer_signed {
            return Err(LegalHoldOrderError::MissingHumanAuthorization(
                "originalProposer",
            ));
        }
        Ok(())
    }
}

/// Caller-established evidence facts for a mechanical redaction status.
///
/// The physical fence and storage owners produce these facts. This reducer
/// consumes them to decide whether the ordered record may update purge state;
/// it does not treat their presence as a destructive operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeStatusFacts {
    /// The status binds the same prior authorizing policy and subject.
    pub prior_authorization_binding: bool,
    /// The owning regional service endorsed this exact status.
    pub regional_service_endorsed: bool,
    /// The copy-storage result was authenticated by the server boundary.
    pub authenticated_storage_result: bool,
    /// The object fence was current for the operation being reported.
    pub fresh_object_fence: bool,
    /// The operation rechecked the current hold and generation under the fence.
    pub no_hold_rechecked_under_fence: bool,
    /// The supplied rows are the complete exact copy inventory.
    pub copy_inventory_complete: bool,
    /// Every nonempty copy acknowledgement authenticated its exact copy row.
    pub copy_acknowledgements_valid: bool,
    /// Backup and snapshot inventory relevant to the object is complete.
    pub backup_inventory_complete: bool,
    /// The anti-resurrection restore/copy fence is durably established.
    pub restore_fence_durable: bool,
    /// Required witnessed human or storage receipts are present.
    pub witnessed_result: bool,
}

impl PurgeStatusFacts {
    /// Constructs an input claiming every fact is satisfied.
    ///
    /// This constructor creates no evidence; it is only a convenience for a
    /// caller that has independently established every fact.
    pub const fn all_satisfied() -> Self {
        Self {
            prior_authorization_binding: true,
            regional_service_endorsed: true,
            authenticated_storage_result: true,
            fresh_object_fence: true,
            no_hold_rechecked_under_fence: true,
            copy_inventory_complete: true,
            copy_acknowledgements_valid: true,
            backup_inventory_complete: true,
            restore_fence_durable: true,
            witnessed_result: true,
        }
    }
}

/// One ordered redaction event.
#[derive(Debug, Clone, Copy)]
pub struct RedactionEvent<'a> {
    /// Decoded redaction payload.
    pub redaction: &'a Redaction,
    /// Caller-computed digest of the exact canonical payload bytes.
    pub payload_digest: &'a [u8],
    /// Exact pre-state before this event.
    pub prestate: EventPrestate,
    /// Human-authorization evidence facts.
    pub human_authorization: HumanAuthorizationFacts,
    /// Mechanical-status evidence facts.
    pub status_evidence: PurgeStatusFacts,
}

/// One ordered legal-hold event.
#[derive(Debug, Clone, Copy)]
pub struct LegalHoldEvent<'a> {
    /// Decoded legal-hold payload.
    pub hold: &'a LegalHold,
    /// Caller-computed digest of the exact canonical acquire payload. It is
    /// required for acquire and ignored for release; release carries that
    /// digest in `hold.acquire_digest`.
    pub acquire_record_digest: &'a [u8],
    /// Exact pre-state before this event.
    pub prestate: EventPrestate,
    /// Human-authorization evidence facts.
    pub human_authorization: HumanAuthorizationFacts,
}

/// Exact ordering refusal. No variant carries object bytes, key material or
/// storage error text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegalHoldOrderError {
    /// A record binds the wrong fixed scope field; the static field name says which.
    ScopeMismatch(&'static str),
    /// The record policy epoch differs from the exact event pre-state.
    PolicyEpochMismatch,
    /// The record cut differs from the exact event pre-state journal cut.
    StaleObservedCut,
    /// A caller-computed digest is not a SHA-384 or SHA-512 digest width.
    InvalidDigestWidth,
    /// A status digest chain field does not match the ordered state.
    DigestChainMismatch(&'static str),
    /// Required human-authorization evidence is absent.
    MissingHumanAuthorization(&'static str),
    /// Required mechanical/status evidence is absent.
    MissingStatusEvidence(&'static str),
    /// An open hold ordered earlier defeats the purge transition.
    LegalHoldSupremacy,
    /// A held status was ordered while no open hold covers the object.
    HoldStatusWithoutHold,
    /// The object has no live purge generation to update.
    UnknownPurgeGeneration,
    /// A generation is absent, regressive, overflowing or otherwise in conflict.
    GenerationConflict,
    /// The generation is already terminal.
    TerminalGeneration,
    /// Replacement generation evidence differs from the superseded generation.
    ReplacementMismatch(&'static str),
    /// Copy inventory is empty, duplicated, reordered, incomplete or changed.
    CopyInventoryMismatch(&'static str),
    /// The wire phase transition is not one of the approved transitions.
    InvalidPhaseTransition(RecordError),
    /// Copy rows contradict the phase they claim.
    InvalidPhaseSemantics(&'static str),
    /// The legal-hold acquire/release replay itself refused the record.
    HoldReplay(RecordError),
}

impl LegalHoldOrderError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::ScopeMismatch(_) => "ERR_LEGAL_HOLD_ORDER_SCOPE_MISMATCH",
            Self::PolicyEpochMismatch => "ERR_LEGAL_HOLD_ORDER_POLICY_EPOCH",
            Self::StaleObservedCut => "ERR_LEGAL_HOLD_ORDER_STALE_CUT",
            Self::InvalidDigestWidth => "ERR_LEGAL_HOLD_ORDER_DIGEST_WIDTH",
            Self::DigestChainMismatch(_) => "ERR_LEGAL_HOLD_ORDER_DIGEST_CHAIN",
            Self::MissingHumanAuthorization(_) => "ERR_LEGAL_HOLD_ORDER_HUMAN_AUTHORIZATION",
            Self::MissingStatusEvidence(_) => "ERR_LEGAL_HOLD_ORDER_STATUS_EVIDENCE",
            Self::LegalHoldSupremacy => "ERR_LEGAL_HOLD_ORDER_HOLD_SUPREMACY",
            Self::HoldStatusWithoutHold => "ERR_LEGAL_HOLD_ORDER_HOLD_STATUS_WITHOUT_HOLD",
            Self::UnknownPurgeGeneration => "ERR_LEGAL_HOLD_ORDER_UNKNOWN_GENERATION",
            Self::GenerationConflict => "ERR_LEGAL_HOLD_ORDER_GENERATION_CONFLICT",
            Self::TerminalGeneration => "ERR_LEGAL_HOLD_ORDER_TERMINAL_GENERATION",
            Self::ReplacementMismatch(_) => "ERR_LEGAL_HOLD_ORDER_REPLACEMENT_MISMATCH",
            Self::CopyInventoryMismatch(_) => "ERR_LEGAL_HOLD_ORDER_COPY_INVENTORY",
            Self::InvalidPhaseTransition(_) => "ERR_LEGAL_HOLD_ORDER_PHASE_TRANSITION",
            Self::InvalidPhaseSemantics(_) => "ERR_LEGAL_HOLD_ORDER_PHASE_SEMANTICS",
            Self::HoldReplay(_) => "ERR_LEGAL_HOLD_ORDER_HOLD_REPLAY",
        }
    }

    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::MissingHumanAuthorization(_) => ErrorClass::Authorization,
            Self::LegalHoldSupremacy | Self::HoldStatusWithoutHold => ErrorClass::Policy,
            Self::ScopeMismatch(_)
            | Self::PolicyEpochMismatch
            | Self::StaleObservedCut
            | Self::DigestChainMismatch(_)
            | Self::GenerationConflict
            | Self::TerminalGeneration
            | Self::ReplacementMismatch(_)
            | Self::CopyInventoryMismatch(_)
            | Self::HoldReplay(_) => ErrorClass::Conflict,
            Self::InvalidDigestWidth
            | Self::MissingStatusEvidence(_)
            | Self::UnknownPurgeGeneration
            | Self::InvalidPhaseTransition(_)
            | Self::InvalidPhaseSemantics(_) => ErrorClass::InvalidInput,
        }
    }
}

impl fmt::Display for LegalHoldOrderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ScopeMismatch(field)
            | Self::DigestChainMismatch(field)
            | Self::MissingHumanAuthorization(field)
            | Self::MissingStatusEvidence(field)
            | Self::ReplacementMismatch(field)
            | Self::CopyInventoryMismatch(field)
            | Self::InvalidPhaseSemantics(field) => write!(f, "{} at {field}", self.code()),
            Self::InvalidPhaseTransition(error) | Self::HoldReplay(error) => {
                write!(f, "{}: {error}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for LegalHoldOrderError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ObjectKey {
    original: TypedId,
    original_seq: u64,
}

fn object_key(original: &TypedId, original_seq: u64) -> ObjectKey {
    ObjectKey {
        original: original.clone(),
        original_seq,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CopyIdentity {
    copy_id: [u8; 16],
    ack_key: [u8; 48],
}

fn inventory(rows: &[CopyRow]) -> Vec<CopyIdentity> {
    rows.iter()
        .map(|row| CopyIdentity {
            copy_id: row.copy_id,
            ack_key: row.ack_key,
        })
        .collect()
}

fn inventory_valid(rows: &[CopyRow]) -> bool {
    if rows.is_empty() {
        return false;
    }
    let mut ids = BTreeMap::new();
    rows.iter().all(|row| ids.insert(row.copy_id, ()).is_none())
}

fn inventory_matches(rows: &[CopyRow], expected: &[CopyIdentity]) -> bool {
    rows.len() == expected.len()
        && rows.iter().zip(expected.iter()).all(|(row, identity)| {
            row.copy_id == identity.copy_id && row.ack_key == identity.ack_key
        })
}

fn digest_width_ok(digest: &[u8]) -> bool {
    matches!(digest.len(), 48 | 64)
}

#[derive(Debug, Clone)]
struct ObjectPurgeState {
    generation: u64,
    phase: Option<u64>,
    region: Vec<u8>,
    policy_epoch: u64,
    authorization_digest: Vec<u8>,
    last_status_digest: Vec<u8>,
    copy_inventory: Vec<CopyIdentity>,
    copy_outcomes: BTreeMap<[u8; 16], u64>,
    release_recheck_pending: bool,
}

impl ObjectPurgeState {
    fn live() -> Self {
        Self {
            generation: 0,
            phase: None,
            region: Vec::new(),
            policy_epoch: 0,
            authorization_digest: Vec::new(),
            last_status_digest: Vec::new(),
            copy_inventory: Vec::new(),
            copy_outcomes: BTreeMap::new(),
            release_recheck_pending: false,
        }
    }

    fn authorized(
        redaction: &Redaction,
        payload_digest: &[u8],
        copy_inventory: Vec<CopyIdentity>,
    ) -> Self {
        let mut copy_outcomes = BTreeMap::new();
        for identity in &copy_inventory {
            copy_outcomes.insert(identity.copy_id, 0);
        }
        Self {
            generation: redaction.generation,
            phase: Some(redaction.phase),
            region: redaction.region.clone(),
            policy_epoch: redaction.ctx.policy_epoch,
            authorization_digest: payload_digest.to_vec(),
            last_status_digest: payload_digest.to_vec(),
            copy_inventory,
            copy_outcomes,
            release_recheck_pending: false,
        }
    }

    fn terminal(&self) -> bool {
        matches!(self.phase, Some(5..=7))
    }
}

/// Serializable snapshot of one object's ordered purge state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgeOrderSnapshot {
    /// Current generation, or 0 before any authorization.
    pub generation: u64,
    /// Current wire phase, or absent while the object is live/unauthorized.
    pub phase: Option<u64>,
    /// Policy epoch that authorized the current generation.
    pub authorization_policy_epoch: u64,
    /// Whether any open hold covers the object at this replay cut.
    pub open_hold: bool,
    /// Whether a release requires a fresh no-hold/generation recheck.
    pub release_recheck_pending: bool,
    /// Latest accepted outcome for each copy in the exact inventory.
    pub copy_outcomes: BTreeMap<[u8; 16], u64>,
}

/// Sans-I/O one-writer reducer for one region.
#[derive(Debug, Clone)]
pub struct LegalHoldOrderSequencer {
    scope: RegionalScope,
    holds: OpenHolds,
    objects: BTreeMap<ObjectKey, ObjectPurgeState>,
    accepted_events: u64,
    last_journal_cut: Option<u64>,
    last_policy_epoch: Option<u64>,
}

impl LegalHoldOrderSequencer {
    /// Creates an empty ordered state for exactly one region.
    pub fn new(scope: RegionalScope) -> Self {
        Self {
            scope,
            holds: OpenHolds::default(),
            objects: BTreeMap::new(),
            accepted_events: 0,
            last_journal_cut: None,
            last_policy_epoch: None,
        }
    }

    /// Number of ordered events accepted, saturating at `u64::MAX`.
    pub const fn accepted_events(&self) -> u64 {
        self.accepted_events
    }

    fn validate_prestate_order(&self, prestate: EventPrestate) -> Result<(), LegalHoldOrderError> {
        if self
            .last_journal_cut
            .is_some_and(|last| prestate.journal_cut <= last)
        {
            return Err(LegalHoldOrderError::StaleObservedCut);
        }
        if self
            .last_policy_epoch
            .is_some_and(|last| prestate.policy_epoch < last)
        {
            return Err(LegalHoldOrderError::PolicyEpochMismatch);
        }
        Ok(())
    }

    fn note_ordered(&mut self, prestate: EventPrestate) {
        self.last_journal_cut = Some(prestate.journal_cut);
        self.last_policy_epoch = Some(prestate.policy_epoch);
        self.accepted_events = self.accepted_events.saturating_add(1);
    }

    fn validate_hold_scope(&self, input: &LegalHoldEvent<'_>) -> Result<(), LegalHoldOrderError> {
        let hold = input.hold;
        if hold.ctx.domain != self.scope.domain {
            return Err(LegalHoldOrderError::ScopeMismatch("ctx.domain"));
        }
        if hold.ctx.journal != self.scope.journal {
            return Err(LegalHoldOrderError::ScopeMismatch("ctx.journal"));
        }
        if hold.ctx.repo != Some(self.scope.repo) {
            return Err(LegalHoldOrderError::ScopeMismatch("ctx.repo"));
        }
        if hold.ctx.target_log != self.scope.target_log {
            return Err(LegalHoldOrderError::ScopeMismatch("ctx.targetLog"));
        }
        if hold.region != self.scope.region {
            return Err(LegalHoldOrderError::ScopeMismatch("region"));
        }
        if hold.ctx.policy_epoch != input.prestate.policy_epoch {
            return Err(LegalHoldOrderError::PolicyEpochMismatch);
        }
        Ok(())
    }

    /// Applies one acquire/release in the one-writer order.
    pub fn apply_hold(&mut self, input: LegalHoldEvent<'_>) -> Result<(), LegalHoldOrderError> {
        input.human_authorization.base_satisfied()?;
        self.validate_prestate_order(input.prestate)?;
        self.validate_hold_scope(&input)?;
        if input.hold.op == HoldOp::Acquire && !digest_width_ok(input.acquire_record_digest) {
            return Err(LegalHoldOrderError::InvalidDigestWidth);
        }
        if input.hold.op == HoldOp::Release
            && !input.acquire_record_digest.is_empty()
            && !digest_width_ok(input.acquire_record_digest)
        {
            return Err(LegalHoldOrderError::InvalidDigestWidth);
        }

        self.holds
            .apply(input.hold, input.acquire_record_digest)
            .map_err(LegalHoldOrderError::HoldReplay)?;

        for target in &input.hold.targets {
            let key = object_key(&target.original, target.original_seq);
            let state = self
                .objects
                .entry(key)
                .or_insert_with(ObjectPurgeState::live);
            if input.hold.op == HoldOp::Release {
                state.release_recheck_pending = true;
            }
        }
        self.note_ordered(input.prestate);
        Ok(())
    }

    fn validate_redaction_scope(
        &self,
        input: &RedactionEvent<'_>,
    ) -> Result<(), LegalHoldOrderError> {
        let redaction = input.redaction;
        if redaction.ctx.domain != self.scope.domain {
            return Err(LegalHoldOrderError::ScopeMismatch("ctx.domain"));
        }
        if redaction.ctx.journal != self.scope.journal {
            return Err(LegalHoldOrderError::ScopeMismatch("ctx.journal"));
        }
        if redaction.ctx.repo != Some(self.scope.repo) {
            return Err(LegalHoldOrderError::ScopeMismatch("ctx.repo"));
        }
        if redaction.ctx.target_log != self.scope.target_log {
            return Err(LegalHoldOrderError::ScopeMismatch("ctx.targetLog"));
        }
        if redaction.region != self.scope.region {
            return Err(LegalHoldOrderError::ScopeMismatch("region"));
        }
        if redaction.ctx.policy_epoch != input.prestate.policy_epoch {
            return Err(LegalHoldOrderError::PolicyEpochMismatch);
        }
        if redaction.observed_cut != input.prestate.journal_cut {
            return Err(LegalHoldOrderError::StaleObservedCut);
        }
        Ok(())
    }

    fn require_status_facts(
        redaction: &Redaction,
        facts: PurgeStatusFacts,
    ) -> Result<(), LegalHoldOrderError> {
        if !facts.prior_authorization_binding {
            return Err(LegalHoldOrderError::MissingStatusEvidence(
                "priorAuthorizationBinding",
            ));
        }
        if !facts.regional_service_endorsed {
            return Err(LegalHoldOrderError::MissingStatusEvidence(
                "regionalServiceEndorsement",
            ));
        }
        if !facts.authenticated_storage_result {
            return Err(LegalHoldOrderError::MissingStatusEvidence(
                "authenticatedStorageResult",
            ));
        }
        if !facts.copy_inventory_complete {
            return Err(LegalHoldOrderError::MissingStatusEvidence(
                "copyInventoryComplete",
            ));
        }
        if redaction.copy_rows.iter().any(|row| row.outcome >= 2)
            && !facts.copy_acknowledgements_valid
        {
            return Err(LegalHoldOrderError::MissingStatusEvidence(
                "copyAcknowledgements",
            ));
        }
        if matches!(redaction.phase, 2 | 3 | 5) {
            if !facts.fresh_object_fence {
                return Err(LegalHoldOrderError::MissingStatusEvidence(
                    "freshObjectFence",
                ));
            }
            if !facts.no_hold_rechecked_under_fence {
                return Err(LegalHoldOrderError::MissingStatusEvidence("noHoldRecheck"));
            }
        }
        if redaction.phase == 5 {
            if !facts.backup_inventory_complete {
                return Err(LegalHoldOrderError::MissingStatusEvidence(
                    "backupInventoryComplete",
                ));
            }
            if !facts.restore_fence_durable {
                return Err(LegalHoldOrderError::MissingStatusEvidence(
                    "restoreFenceDurable",
                ));
            }
            if !facts.witnessed_result {
                return Err(LegalHoldOrderError::MissingStatusEvidence(
                    "witnessedResult",
                ));
            }
        }
        Ok(())
    }

    fn validate_existing_shape(
        state: &ObjectPurgeState,
        redaction: &Redaction,
    ) -> Result<(), LegalHoldOrderError> {
        if state.phase.is_none() || state.terminal() {
            return Err(if state.terminal() {
                LegalHoldOrderError::TerminalGeneration
            } else {
                LegalHoldOrderError::UnknownPurgeGeneration
            });
        }
        if state.generation != redaction.generation {
            return Err(LegalHoldOrderError::GenerationConflict);
        }
        if state.region != redaction.region {
            return Err(LegalHoldOrderError::ScopeMismatch("region"));
        }
        if !inventory_matches(&redaction.copy_rows, &state.copy_inventory) {
            return Err(LegalHoldOrderError::CopyInventoryMismatch("inventory"));
        }
        Ok(())
    }

    fn validate_digest_chain(
        state: &ObjectPurgeState,
        redaction: &Redaction,
    ) -> Result<(), LegalHoldOrderError> {
        if redaction.auth_digest_ref != state.authorization_digest {
            return Err(LegalHoldOrderError::DigestChainMismatch("authDigestRef"));
        }
        if redaction.prev_status_digest != state.last_status_digest {
            return Err(LegalHoldOrderError::DigestChainMismatch("prevStatusDigest"));
        }
        Ok(())
    }

    fn finish_status(state: &mut ObjectPurgeState, redaction: &Redaction, payload_digest: &[u8]) {
        for row in &redaction.copy_rows {
            state.copy_outcomes.insert(row.copy_id, row.outcome);
        }
        state.phase = Some(redaction.phase);
        state.last_status_digest = payload_digest.to_vec();
        state.release_recheck_pending = false;
    }

    fn apply_phase_one(&mut self, input: &RedactionEvent<'_>) -> Result<(), LegalHoldOrderError> {
        input.human_authorization.base_satisfied()?;
        if !input.status_evidence.copy_inventory_complete {
            return Err(LegalHoldOrderError::MissingStatusEvidence(
                "copyInventoryComplete",
            ));
        }
        if !inventory_valid(&input.redaction.copy_rows) {
            return Err(LegalHoldOrderError::CopyInventoryMismatch("initial"));
        }
        if input
            .redaction
            .copy_rows
            .iter()
            .any(|row| row.outcome != 0 || !row.ack.is_empty())
        {
            return Err(LegalHoldOrderError::InvalidPhaseSemantics(
                "initialRowsNotRegistered",
            ));
        }
        if self
            .holds
            .is_held_version(&input.redaction.original, input.redaction.original_seq)
        {
            return Err(LegalHoldOrderError::LegalHoldSupremacy);
        }

        let key = object_key(&input.redaction.original, input.redaction.original_seq);
        let copy_inventory = inventory(&input.redaction.copy_rows);
        let state = self
            .objects
            .entry(key)
            .or_insert_with(ObjectPurgeState::live);
        match state.phase {
            None => {
                if input.redaction.generation != 1 {
                    return Err(LegalHoldOrderError::GenerationConflict);
                }
                if !input.redaction.prev_status_digest.is_empty() {
                    return Err(LegalHoldOrderError::DigestChainMismatch(
                        "initialPrevStatusDigest",
                    ));
                }
            }
            Some(7) => {
                let Some(expected_generation) = state.generation.checked_add(1) else {
                    return Err(LegalHoldOrderError::GenerationConflict);
                };
                if input.redaction.generation != expected_generation {
                    return Err(LegalHoldOrderError::GenerationConflict);
                }
                if input.redaction.prev_status_digest != state.last_status_digest {
                    return Err(LegalHoldOrderError::DigestChainMismatch(
                        "replacementPrevStatusDigest",
                    ));
                }
                if !inventory_matches(&input.redaction.copy_rows, &state.copy_inventory) {
                    return Err(LegalHoldOrderError::ReplacementMismatch("copyInventory"));
                }
                if input.redaction.region != state.region {
                    return Err(LegalHoldOrderError::ReplacementMismatch("region"));
                }
                if input.redaction.reason != 1 {
                    return Err(LegalHoldOrderError::ReplacementMismatch("reason"));
                }
            }
            Some(_) => {
                if state.terminal() {
                    return Err(LegalHoldOrderError::TerminalGeneration);
                }
                return Err(LegalHoldOrderError::GenerationConflict);
            }
        }

        *state =
            ObjectPurgeState::authorized(input.redaction, input.payload_digest, copy_inventory);
        Ok(())
    }

    fn validate_live_transition(
        state: &ObjectPurgeState,
        input: &RedactionEvent<'_>,
    ) -> Result<(), LegalHoldOrderError> {
        Self::validate_existing_shape(state, input.redaction)?;
        Self::validate_digest_chain(state, input.redaction)?;
        input
            .redaction
            .check_transition(state.phase)
            .map_err(LegalHoldOrderError::InvalidPhaseTransition)?;
        for row in &input.redaction.copy_rows {
            let was_removed = state
                .copy_outcomes
                .get(&row.copy_id)
                .is_some_and(|outcome| *outcome == 2);
            if was_removed && row.outcome != 2 {
                return Err(LegalHoldOrderError::InvalidPhaseSemantics(
                    "removedCopyRegressed",
                ));
            }
        }
        Self::require_status_facts(input.redaction, input.status_evidence)
    }

    fn live_state_mut(
        &mut self,
        redaction: &Redaction,
    ) -> Result<&mut ObjectPurgeState, LegalHoldOrderError> {
        let key = object_key(&redaction.original, redaction.original_seq);
        self.objects
            .get_mut(&key)
            .ok_or(LegalHoldOrderError::UnknownPurgeGeneration)
    }

    fn apply_intent(&mut self, input: &RedactionEvent<'_>) -> Result<(), LegalHoldOrderError> {
        if self
            .holds
            .is_held_version(&input.redaction.original, input.redaction.original_seq)
        {
            return Err(LegalHoldOrderError::LegalHoldSupremacy);
        }
        let state = self.live_state_mut(input.redaction)?;
        Self::validate_live_transition(state, input)?;
        Self::finish_status(state, input.redaction, input.payload_digest);
        Ok(())
    }

    fn apply_partial(&mut self, input: &RedactionEvent<'_>) -> Result<(), LegalHoldOrderError> {
        if self
            .holds
            .is_held_version(&input.redaction.original, input.redaction.original_seq)
        {
            return Err(LegalHoldOrderError::LegalHoldSupremacy);
        }
        let rows = &input.redaction.copy_rows;
        let any_failure_or_unknown = rows.iter().any(|row| matches!(row.outcome, 4 | 5));
        let any_removed = rows.iter().any(|row| row.outcome == 2);
        let any_not_removed = rows.iter().any(|row| row.outcome != 2);
        if !(any_failure_or_unknown || (any_removed && any_not_removed)) {
            return Err(LegalHoldOrderError::InvalidPhaseSemantics(
                "partialRowsDoNotShowPartialOrFailure",
            ));
        }
        let state = self.live_state_mut(input.redaction)?;
        Self::validate_live_transition(state, input)?;
        Self::finish_status(state, input.redaction, input.payload_digest);
        Ok(())
    }

    fn validate_no_new_removal_under_hold(
        state: &ObjectPurgeState,
        rows: &[CopyRow],
    ) -> Result<(), LegalHoldOrderError> {
        for row in rows {
            let already_removed = state
                .copy_outcomes
                .get(&row.copy_id)
                .is_some_and(|outcome| *outcome == 2);
            if row.outcome == 2 && !already_removed {
                return Err(LegalHoldOrderError::InvalidPhaseSemantics(
                    "newRemovalAfterHold",
                ));
            }
        }
        Ok(())
    }

    fn apply_held(&mut self, input: &RedactionEvent<'_>) -> Result<(), LegalHoldOrderError> {
        if !self
            .holds
            .is_held_version(&input.redaction.original, input.redaction.original_seq)
        {
            return Err(LegalHoldOrderError::HoldStatusWithoutHold);
        }
        let state = self.live_state_mut(input.redaction)?;
        Self::validate_live_transition(state, input)?;
        Self::validate_no_new_removal_under_hold(state, &input.redaction.copy_rows)?;
        Self::finish_status(state, input.redaction, input.payload_digest);
        Ok(())
    }

    fn apply_complete(&mut self, input: &RedactionEvent<'_>) -> Result<(), LegalHoldOrderError> {
        if self
            .holds
            .is_held_version(&input.redaction.original, input.redaction.original_seq)
        {
            return Err(LegalHoldOrderError::LegalHoldSupremacy);
        }
        if !input.redaction.copy_rows.iter().all(|row| row.outcome == 2) {
            return Err(LegalHoldOrderError::InvalidPhaseSemantics(
                "completeRowsNotRemoved",
            ));
        }
        let state = self.live_state_mut(input.redaction)?;
        Self::validate_live_transition(state, input)?;
        Self::finish_status(state, input.redaction, input.payload_digest);
        Ok(())
    }

    fn apply_terminal(&mut self, input: &RedactionEvent<'_>) -> Result<(), LegalHoldOrderError> {
        input.human_authorization.terminal_satisfied()?;
        if input.redaction.phase == 7 && input.redaction.reason != 4 {
            return Err(LegalHoldOrderError::InvalidPhaseSemantics(
                "supersededReason",
            ));
        }
        let hold_open = self
            .holds
            .is_held_version(&input.redaction.original, input.redaction.original_seq);
        let state = self.live_state_mut(input.redaction)?;
        Self::validate_live_transition(state, input)?;
        if hold_open {
            Self::validate_no_new_removal_under_hold(state, &input.redaction.copy_rows)?;
        }
        if input.redaction.phase == 7 {
            for row in &input.redaction.copy_rows {
                let last_outcome = state.copy_outcomes.get(&row.copy_id).copied();
                if last_outcome != Some(row.outcome) {
                    return Err(LegalHoldOrderError::ReplacementMismatch("lastOutcomes"));
                }
            }
        }
        Self::finish_status(state, input.redaction, input.payload_digest);
        Ok(())
    }

    /// Applies one ordered redaction authorization/status.
    pub fn apply_redaction(
        &mut self,
        input: RedactionEvent<'_>,
    ) -> Result<(), LegalHoldOrderError> {
        if !digest_width_ok(input.payload_digest) {
            return Err(LegalHoldOrderError::InvalidDigestWidth);
        }
        self.validate_prestate_order(input.prestate)?;
        self.validate_redaction_scope(&input)?;
        let outcome = match input.redaction.phase {
            1 => self.apply_phase_one(&input),
            2 => self.apply_intent(&input),
            3 => self.apply_partial(&input),
            4 => self.apply_held(&input),
            5 => self.apply_complete(&input),
            6 | 7 => self.apply_terminal(&input),
            _ => Err(LegalHoldOrderError::InvalidPhaseSemantics("phase")),
        };
        if outcome.is_ok() {
            self.note_ordered(input.prestate);
        }
        outcome
    }

    /// Returns the ordered state for one object at this replay cut.
    pub fn snapshot(&self, original: &TypedId, original_seq: u64) -> Option<PurgeOrderSnapshot> {
        let key = object_key(original, original_seq);
        let state = self.objects.get(&key)?;
        Some(PurgeOrderSnapshot {
            generation: state.generation,
            phase: state.phase,
            authorization_policy_epoch: state.policy_epoch,
            open_hold: self.holds.is_held_version(original, original_seq),
            release_recheck_pending: state.release_recheck_pending,
            copy_outcomes: state.copy_outcomes.clone(),
        })
    }

    /// Whether the exact current generation may be certified as completely purged.
    ///
    /// This is deliberately narrower than marker verification: it only answers
    /// the legal-hold/order fact. Full marker proof assembly belongs to the
    /// marker verifier owner.
    pub fn complete_purge_permitted(
        &self,
        original: &TypedId,
        original_seq: u64,
        generation: u64,
    ) -> bool {
        let key = object_key(original, original_seq);
        self.objects.get(&key).is_some_and(|state| {
            state.generation == generation
                && state.phase == Some(5)
                && !self.holds.is_held_version(original, original_seq)
        })
    }
}

#[cfg(test)]
mod tests;
