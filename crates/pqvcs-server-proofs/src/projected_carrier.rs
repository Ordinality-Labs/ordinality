//! Projected-carrier dispatch for decoded authority-event projection bodies.
//!
//! Rows bind exact `(event type, subject tag)` pairs to the identity (`I`),
//! repository (`R`) or artifact (`Flog`) projection log. Type-2 land
//! `action/v2` moves main; the other R rows do not. Journal types 0, 7, 8,
//! 10, 11 and 12 have separate owners and are refused as non-projected.
//!
//! This is PB-local admission only: it does not decode subjects, verify
//! signatures, count packages, open evidence preimages or mutate caller state.
//! Typed evidence IDs do not reveal their preimage roles. This layer therefore
//! verifies well-formed sorted unique IDs, their injected hash commitment and
//! the minimum number of distinct unconditional evidence preimages named by a
//! row. UsedVotes and ConflictResolution are conditional closure vocabulary
//! (a decision may use no votes and a merge may have no conflict). Semantically
//! binding or rejecting extra IDs is the proof preimage owner's responsibility.

use std::fmt;

use self::CarrierKind::{Flog, Identity, Repo};
use self::PrimarySlot::{Generated, Role1PlusRole9, Role1Signer};
use pqvcs_server_foundation::rec_codec::Reader as RecordReader;
use pqvcs_server_identity::authority_event::EventType::{
    ArtifactAccepted, IdentityCommitted, LegalHoldCommitted, PolicyCommitted, RedactionCommitted,
    RepoAccepted,
};
use pqvcs_server_identity::authority_event::{EventType, ProjectionBody};
use pqvcs_server_identity::{approval_v2, delegation_revocation, delegation_v2, identity_v2};
use pqvcs_server_ops::{
    hold_approval, policy_receipt, redaction, release_manifest, review_verdict,
};
use pqvcs_wire::policy;

const ACTION_V2_TAG: &[u8] = b"pqvcs/action/v2\0";
const AGENTRUN_V1_TAG: &[u8] = b"pqvcs/agentrun/v1\0";
const ARTIFACT_SIG_V1_TAG: &[u8] = b"pqvcs/artifactsig/v1\0";
const LEGALHOLD_V1_TAG: &[u8] = b"pqvcs/legalhold/v1\0";

/// The projected log that carries an accepted entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CarrierKind {
    /// The identity log (`I`).
    Identity,
    /// A repository log (`R`).
    Repo,
    /// The artifact log (`Flog`).
    Flog,
    /// The authority journal (`J`), never a projection carrier for PB here.
    JournalOnly,
}

/// The primary signing slot required by a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrimarySlot {
    /// A signed subject whose PB actor is the nonzero primary signer key.
    Role1Signer,
    /// Deterministic server output: no signed header, actor `K(0)`, empty
    /// signature hash and an empty package list.
    Generated,
    /// An artifact primary role-1 signature plus the separate scoped role-9
    /// promotion package.
    Role1PlusRole9,
}

/// A form-3 evidence role in a row's closure dictionary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceRole {
    /// The signed candidate evaluated for a held or reviewed land.
    SignedCandidate,
    /// The generated `holdsubject/v1` preimage.
    HoldSubject,
    /// Votes referenced by the decision tuple.
    UsedVotes,
    /// Operations or boundary evidence for the evaluated land.
    Operations,
    /// Merge-conflict and merge-resolution evidence, when a conflict exists.
    ConflictResolution,
    /// The artifact statement referenced by an artifact promotion.
    ArtifactStatement,
}

impl EvidenceRole {
    /// Whether presence of this role depends on the decision or merge shape.
    ///
    /// Votes are present only when the decision tuple references them, and
    /// conflict/resolution evidence exists only for a conflicted merge. Such
    /// roles remain in the dictionary so the later proof-preimage decoder has
    /// a closed vocabulary, but they cannot be unconditional PB requirements.
    pub const fn conditional(self) -> bool {
        matches!(self, Self::UsedVotes | Self::ConflictResolution)
    }
}

/// One exact `(event type, subject tag)` projection row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarrierRow {
    /// The authority-event discriminant.
    pub event: EventType,
    /// Exact subject tag, including its terminal NUL.
    pub tag: &'static [u8],
    /// Projection log for the entry.
    pub carrier: CarrierKind,
    /// Required primary signing slot.
    pub slot: PrimarySlot,
    /// Whether acceptance must move the repository main head.
    pub moves_main: bool,
    /// Closed evidence-role dictionary for this subject class.
    ///
    /// Unconditional roles impose a minimum number of distinct evidence IDs.
    /// Conditional roles are vocabulary for the proof-preimage owner and do
    /// not impose that minimum.
    pub evidence: &'static [EvidenceRole],
}

/// The approved projection rows. A subject not in its type row is not a
/// projected entry subject at all.
pub const ROWS: &[CarrierRow] = &[
    row(
        IdentityCommitted,
        identity_v2::TAG,
        Identity,
        Role1Signer,
        false,
        &[],
    ),
    row(
        IdentityCommitted,
        approval_v2::TAG,
        Identity,
        Role1Signer,
        false,
        &[],
    ),
    row(
        RepoAccepted,
        ACTION_V2_TAG,
        Repo,
        Role1Signer,
        true,
        &[EvidenceRole::Operations, EvidenceRole::ConflictResolution],
    ),
    row(
        RepoAccepted,
        delegation_v2::TAG,
        Repo,
        Role1Signer,
        false,
        &[],
    ),
    row(
        RepoAccepted,
        delegation_revocation::TAG,
        Repo,
        Role1Signer,
        false,
        &[],
    ),
    row(
        RepoAccepted,
        review_verdict::TAG,
        Repo,
        Role1Signer,
        false,
        &[EvidenceRole::SignedCandidate],
    ),
    row(
        RepoAccepted,
        hold_approval::TAG,
        Repo,
        Role1Signer,
        false,
        &[EvidenceRole::HoldSubject],
    ),
    row(
        RepoAccepted,
        policy_receipt::TAG,
        Repo,
        Generated,
        false,
        &[
            EvidenceRole::SignedCandidate,
            EvidenceRole::HoldSubject,
            EvidenceRole::Operations,
            EvidenceRole::UsedVotes,
        ],
    ),
    row(RepoAccepted, AGENTRUN_V1_TAG, Repo, Role1Signer, false, &[]),
    row(PolicyCommitted, policy::TAG, Repo, Role1Signer, false, &[]),
    row(
        RedactionCommitted,
        redaction::TAG,
        Repo,
        Role1Signer,
        false,
        &[],
    ),
    row(
        LegalHoldCommitted,
        LEGALHOLD_V1_TAG,
        Repo,
        Role1Signer,
        false,
        &[],
    ),
    row(
        ArtifactAccepted,
        ARTIFACT_SIG_V1_TAG,
        Flog,
        Role1PlusRole9,
        false,
        &[],
    ),
    row(
        ArtifactAccepted,
        release_manifest::TAG,
        Flog,
        Role1PlusRole9,
        false,
        &[EvidenceRole::ArtifactStatement],
    ),
];

const fn row(
    event: EventType,
    tag: &'static [u8],
    carrier: CarrierKind,
    slot: PrimarySlot,
    moves_main: bool,
    evidence: &'static [EvidenceRole],
) -> CarrierRow {
    CarrierRow {
        event,
        tag,
        carrier,
        slot,
        moves_main,
        evidence,
    }
}

/// The separate owner of a journal-only event type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Owner {
    /// Type 0, authority genesis.
    Genesis,
    /// Type 7, log-key lifecycle.
    LogKey,
    /// Type 8, repository binding.
    RepoBinding,
    /// Type 10, issuance seal.
    IssuanceSeal,
    /// Type 11, root activation.
    RootActivation,
    /// Type 12, stop disposition.
    StopDisposition,
}

/// A projected-carrier refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierError {
    /// The entry was offered on the wrong projection log.
    WrongCarrier {
        /// Carrier required by the exact row.
        expected: CarrierKind,
        /// Carrier on which the entry was offered.
        actual: CarrierKind,
    },
    /// The primary signer shape does not match the row.
    WrongSlot {
        /// Slot required by the exact row.
        expected: PrimarySlot,
        /// Slot shape visible in PB.
        actual: PrimarySlot,
    },
    /// The `(event, subject tag)` pair has no approved projection row.
    UnknownSubject,
    /// The event is journal-only and belongs to another owner.
    NotProjected {
        /// The separate owner of the event type.
        owner: Owner,
    },
    /// Evidence IDs are malformed, unsorted, duplicated, insufficient or do
    /// not hash to `pb.evidence_set`.
    EvidenceMismatch,
    /// `pb.repo_index` is not the next projected-log position.
    IndexNotNext {
        /// Required next index.
        expected: u64,
        /// Index carried by PB.
        actual: u64,
    },
    /// A no-move row changed heads, or a land row failed to change them.
    MainMoved,
}

impl CarrierError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::WrongCarrier { .. } => "ERR_CARRIER_WRONG_CARRIER",
            Self::WrongSlot { .. } => "ERR_CARRIER_WRONG_SLOT",
            Self::UnknownSubject => "ERR_CARRIER_UNKNOWN_SUBJECT",
            Self::NotProjected { .. } => "ERR_CARRIER_NOT_PROJECTED",
            Self::EvidenceMismatch => "ERR_CARRIER_EVIDENCE_MISMATCH",
            Self::IndexNotNext { .. } => "ERR_CARRIER_INDEX_NOT_NEXT",
            Self::MainMoved => "ERR_CARRIER_MAIN_MOVED",
        }
    }
}

impl fmt::Display for CarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongCarrier { expected, actual } => {
                write!(f, "{} expected {expected:?} actual {actual:?}", self.code())
            }
            Self::WrongSlot { expected, actual } => {
                write!(f, "{} expected {expected:?} actual {actual:?}", self.code())
            }
            Self::NotProjected { owner } => {
                write!(f, "{} owner {owner:?}", self.code())
            }
            Self::IndexNotNext { expected, actual } => {
                write!(f, "{} expected {expected} actual {actual}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for CarrierError {}

/// Finds the exact approved row for an event type and subject tag.
///
/// Journal-only events are refused before tag lookup and name their owner.
/// A recognized tag under the wrong event type, a form-3-only subject such as
/// holdsubject/v1, and every unregistered tag are [`CarrierError::UnknownSubject`].
pub fn dispatch(event: EventType, subject_tag: &[u8]) -> Result<&'static CarrierRow, CarrierError> {
    let owner = match event {
        EventType::AuthorityGenesis => Some(Owner::Genesis),
        EventType::LogKeyLifecycle => Some(Owner::LogKey),
        EventType::RepoBound => Some(Owner::RepoBinding),
        EventType::IssuanceSealed => Some(Owner::IssuanceSeal),
        EventType::RootActivated => Some(Owner::RootActivation),
        EventType::StopDisposition => Some(Owner::StopDisposition),
        _ => None,
    };
    if let Some(owner) = owner {
        return Err(CarrierError::NotProjected { owner });
    }
    ROWS.iter()
        .find(|row| row.event == event && row.tag == subject_tag)
        .ok_or(CarrierError::UnknownSubject)
}

/// Injects the native hash commitment for a sorted unique evidence-ID list.
///
/// The core has no hash dependency. Implementations must return the native
/// hash of the exact canonical `L(ID(evidence))||L(package)` preimage for the
/// IDs supplied; package selection belongs to the caller because PB dispatch
/// does not receive the detached package list.
pub trait EvidenceHasher {
    /// Hashes the already validated sorted unique encoded typed IDs.
    fn evidence_set(&self, ids_sorted_unique: &[Vec<u8>]) -> Vec<u8>;
}

/// One offered projected entry and the PB decoded from its authority event.
#[derive(Debug, Clone, Copy)]
pub struct Offered<'a> {
    /// Authority-event type containing the PB.
    pub event: EventType,
    /// Exact subject tag, including the terminal NUL.
    pub subject_tag: &'a [u8],
    /// Projection body decoded from the authority event.
    pub pb: &'a ProjectionBody,
    /// Projection log on which the entry is offered.
    pub carrier: CarrierKind,
    /// Cached derivation of whether `pb.actor` is all zero.
    ///
    /// [`Offered::new`] computes this field. Admission re-derives the fact
    /// from PB itself, so a stale caller-written cache cannot change the
    /// result.
    pub actor_zero: bool,
    /// Encoded typed IDs of supplied evidence, sorted by encoded bytes and unique.
    pub evidence_ids: &'a [Vec<u8>],
}

impl<'a> Offered<'a> {
    /// Builds an offer, deriving `actor_zero` from the PB actor.
    pub fn new(
        event: EventType,
        subject_tag: &'a [u8],
        pb: &'a ProjectionBody,
        carrier: CarrierKind,
        evidence_ids: &'a [Vec<u8>],
    ) -> Self {
        Self {
            event,
            subject_tag,
            pb,
            carrier,
            actor_zero: actor_is_zero(pb),
            evidence_ids,
        }
    }
}

/// The result of a successful pure admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    /// The next projected-log index after this entry (`offered index + 1`,
    /// computed with checked arithmetic).
    pub next_index: u64,
}

fn actor_is_zero(pb: &ProjectionBody) -> bool {
    pb.actor.iter().all(|byte| *byte == 0)
}

fn sorted_unique(ids: &[Vec<u8>]) -> bool {
    let mut previous: Option<&[u8]> = None;
    for id in ids {
        if previous.is_some_and(|prior| prior >= id.as_slice()) {
            return false;
        }
        previous = Some(id.as_slice());
    }
    true
}

fn encoded_typed_id(id: &[u8]) -> bool {
    let mut reader = RecordReader::new(id);
    reader.id().is_ok() && reader.finish().is_ok()
}

fn unconditional_evidence_count(row: &CarrierRow) -> usize {
    row.evidence
        .iter()
        .filter(|role| !role.conditional())
        .count()
}

fn check_evidence(
    row: &CarrierRow,
    offered: &Offered<'_>,
    hasher: &dyn EvidenceHasher,
) -> Result<(), CarrierError> {
    if !sorted_unique(offered.evidence_ids)
        || offered.evidence_ids.iter().any(|id| !encoded_typed_id(id))
    {
        return Err(CarrierError::EvidenceMismatch);
    }
    if offered.evidence_ids.len() < unconditional_evidence_count(row) {
        return Err(CarrierError::EvidenceMismatch);
    }
    if hasher.evidence_set(offered.evidence_ids) != offered.pb.evidence_set {
        return Err(CarrierError::EvidenceMismatch);
    }
    Ok(())
}

/// Performs the stateless PB admission checks in their deterministic order.
///
/// The checks are dispatch, exact carrier, primary slot, main-head movement,
/// next index, then evidence commitment. The function is pure and never takes
/// mutable state. Every error is returned before the checked successor index
/// is produced, so a wrong carrier or any later refusal leaves the caller's
/// index unchanged. Package contents, envelope signature shape and semantic
/// evidence-role binding require data deliberately not present in this API and
/// remain verifier responsibilities outside this module.
pub fn admit(
    next_index: u64,
    offered: &Offered<'_>,
    hasher: &dyn EvidenceHasher,
) -> Result<Admitted, CarrierError> {
    let row = dispatch(offered.event, offered.subject_tag)?;

    if offered.carrier != row.carrier {
        return Err(CarrierError::WrongCarrier {
            expected: row.carrier,
            actual: offered.carrier,
        });
    }

    let generated = actor_is_zero(offered.pb);
    let slot_matches = match row.slot {
        PrimarySlot::Generated => generated,
        PrimarySlot::Role1Signer | PrimarySlot::Role1PlusRole9 => !generated,
    };
    if !slot_matches {
        let actual = if generated {
            PrimarySlot::Generated
        } else {
            PrimarySlot::Role1Signer
        };
        return Err(CarrierError::WrongSlot {
            expected: row.slot,
            actual,
        });
    }

    let heads_equal = offered.pb.expected_head == offered.pb.new_head;
    if heads_equal == row.moves_main {
        return Err(CarrierError::MainMoved);
    }

    if offered.pb.repo_index != next_index {
        return Err(CarrierError::IndexNotNext {
            expected: next_index,
            actual: offered.pb.repo_index,
        });
    }

    check_evidence(row, offered, hasher)?;

    let Some(advanced) = next_index.checked_add(1) else {
        return Err(CarrierError::IndexNotNext {
            expected: next_index,
            actual: offered.pb.repo_index,
        });
    };
    Ok(Admitted {
        next_index: advanced,
    })
}

#[cfg(test)]
mod tests;
