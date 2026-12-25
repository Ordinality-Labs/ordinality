//! Enrollment notice construction and wait evaluation (M4 task 4.34).
//!
//! This module is the sans-I/O identity-client half of enrollment notices. It
//! builds exact `approval/v2` notice records and the detached role-7 signing
//! input that the independently held notice/monitor key must sign. It also
//! reduces the client-visible wait state for one exact enrollment proposal.
//!
//! The security split is deliberate:
//!
//! * a delivery acknowledgement (`decision = delivered`) proves only that the
//!   exact proposal event was delivered to the independent monitor;
//! * delivery never counts as owner consent and never counts as an ordinary
//!   enrollment vote;
//! * a wait becomes releasable only after an explicit owner-release notice for
//!   the same domain/log/account/proposal/generation, signed by the same
//!   pinned independent notice key;
//! * cancellation or replacement of the proposal blocks use of the wait; and
//! * when every owner factor is lost there is no fallback release path. The
//!   account must use the recovery path instead.
//!
//! Cryptographic signature verification and transport are outside this crate.
//! As in the recovery client, callers sign the canonical challenge bytes and
//! construct [`VerifiedNoticeSignature`] only after that verification succeeds.

use std::fmt;

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_u64, Ctx, Reader, RecordError, RecordErrorKind, SignedHeader,
};
use pqvcs_server_foundation::wire::{WireError, ALG_STRICT};
use pqvcs_server_identity::approval_v2::{
    decode as decode_approval, ApprovalCarrier, ApprovalPin, ApprovalRole, ApprovalV2, Decision,
    TAG as APPROVAL_TAG,
};
use pqvcs_server_identity::certificate_lifecycle::typed_key_ids;
use pqvcs_server_identity::endorsement::{
    encode_packages, EndorsementError, Package, Role, AUTH_INPUT_PREFIX,
};

/// Exact enrollment event a notice is about.
///
/// `proposal` is the native typed content ID `(algorithm, digest)` of the exact
/// pending identity transition. `lineage` is not repeated in `approval/v2`; it
/// is retained here so the client never mixes notices for a same-account
/// replacement lineage that happens to reuse other scope fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentEvent {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Identity projection log.
    pub identity_log: [u8; 16],
    /// Account owning the pending enrollment.
    pub account: [u8; 16],
    /// Immutable lineage whose enrollment is waiting.
    pub lineage: [u8; 16],
    /// Exact policy epoch at the request prefix.
    pub policy_epoch: u64,
    /// Typed payload ID of the exact pending proposal.
    pub proposal: (Vec<u8>, Vec<u8>),
    /// Exact generation named by the proposal.
    pub generation: u64,
}

/// Independent client pins and notice-key material for one enrollment wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentNoticePins {
    /// Authority journal.
    pub journal: [u8; 16],
    /// Exact prior journal-header digest at the request prefix.
    pub parent: [u8; 48],
    /// Exact digest of the prior signed policy payload.
    pub prior_policy: [u8; 48],
    /// Whether the exact policy enables enrollment waiting.
    pub wait_enabled: bool,
    /// Independently enrolled owner notice typed public key.
    ///
    /// This is public-key material only. The matching secret must be held by
    /// the independent monitor/owner notice factor and never enters this API.
    pub notice_typed_pk: Vec<u8>,
}

/// Detached-scope facts every notice signature must bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentNoticeScope {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal.
    pub journal: [u8; 16],
    /// Identity projection log.
    pub identity_log: [u8; 16],
    /// Exact policy epoch at the request prefix.
    pub policy_epoch: u64,
    /// Exact prior journal-header digest.
    pub parent: [u8; 48],
    /// Exact digest of the prior signed policy payload.
    pub prior_policy: [u8; 48],
}

impl EnrollmentNoticeScope {
    /// Derives the scope from exact independent pins and the exact event.
    pub fn new(pins: &EnrollmentNoticePins, event: &EnrollmentEvent) -> Self {
        Self {
            domain: event.domain,
            journal: pins.journal,
            identity_log: event.identity_log,
            policy_epoch: event.policy_epoch,
            parent: pins.parent,
            prior_policy: pins.prior_policy,
        }
    }
}

/// Notice decisions the independent notice key may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoticeDecision {
    /// The exact event was delivered to the independent monitor.
    Delivered,
    /// The owner explicitly released the exact wait.
    OwnerRelease,
}

impl NoticeDecision {
    /// Approval wire decision.
    pub const fn approval_decision(self) -> Decision {
        match self {
            Self::Delivered => Decision::Delivered,
            Self::OwnerRelease => Decision::OwnerRelease,
        }
    }

    fn from_approval(decision: Decision) -> Option<Self> {
        match decision {
            Decision::Delivered => Some(Self::Delivered),
            Decision::OwnerRelease => Some(Self::OwnerRelease),
            Decision::Approve | Decision::Cancel => None,
        }
    }
}

/// Client input needed to construct one notice approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentNoticeInput {
    /// Independent pins and the pinned notice key.
    pub pins: EnrollmentNoticePins,
    /// Exact event being noticed.
    pub event: EnrollmentEvent,
    /// Notice decision to construct.
    pub decision: NoticeDecision,
    /// Typed public keys of ordinary owner devices and recovery factors that
    /// the notice key must be independent of. The client derives these from
    /// replayed state or the genesis/pin bundle; an empty list does not prove
    /// independence.
    pub independence_exclusions: Vec<Vec<u8>>,
    /// Whether every owner-controlled release factor is currently lost.
    pub lost_all_factors: bool,
}

/// A canonical unsigned notice approval and its one-use signing challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentNoticeChallenge {
    /// Exact detached scope the verifier must recover from the signature input.
    pub scope: EnrollmentNoticeScope,
    /// Canonical complete `approval/v2` payload.
    pub subject_payload: Vec<u8>,
    /// The same payload decoded by the strict approval decoder.
    pub approval: ApprovalV2,
    /// Required detached role; always [`Role::IndependentNotice`].
    pub role: Role,
    /// Typed Key_ID of the pinned independent notice key.
    pub signer: [u8; 48],
    /// Signature algorithm required for the package.
    pub algorithm: Vec<u8>,
    /// Exact bytes to sign.
    pub signing_input: Vec<u8>,
    /// Notice decision carried by the challenge.
    pub decision: NoticeDecision,
}

/// A notice payload plus its canonical detached package list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentNoticeSubmission {
    /// Challenge whose exact payload is signed.
    pub challenge: EnrollmentNoticeChallenge,
    /// The single required detached package.
    pub package: Package,
    /// Canonical `L(package)` encoding.
    pub encoded_packages: Vec<u8>,
}

/// One cryptographically verified detached notice signature.
///
/// Constructing this value is evidence that the caller verified the signature
/// over [`EnrollmentNoticeChallenge::signing_input`]; this module then checks
/// the exact event, scope, role and key binding.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedNoticeSignature<'a> {
    /// Detached role that verified; must be independent notice/release.
    pub role: Role,
    /// Signer Key_ID whose private key produced the verified signature.
    pub signer: [u8; 48],
    /// Exact scope recovered from the verified signing input.
    pub scope: &'a EnrollmentNoticeScope,
    /// Complete approval payload covered by the verified signature.
    pub subject_payload: &'a [u8],
}

/// A verified, exact notice event in identity-log order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEnrollmentNotice {
    /// Exact event the notice names.
    pub event: EnrollmentEvent,
    /// Notice decision.
    pub decision: NoticeDecision,
    /// Independent notice signer.
    pub signer: [u8; 48],
    /// Identity-log position or other monotone ordering position supplied by the caller.
    pub sequence: u64,
}

/// Control events that terminate the usefulness of a pending enrollment wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollmentControlKind {
    /// The exact proposal was cancelled or withdrawn.
    Cancelled,
    /// The exact proposal was replaced by a different proposal payload ID.
    Replaced {
        /// Typed payload ID of the replacement proposal.
        replacement: (Vec<u8>, Vec<u8>),
    },
}

/// A cancellation or replacement observation in identity-log order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentControlEvent {
    /// Identity-log position or other monotone ordering position supplied by the caller.
    pub sequence: u64,
    /// Terminal control kind.
    pub kind: EnrollmentControlKind,
}

/// Client input for reducing the state of one enrollment wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentWaitInput {
    /// Independent pins and the pinned notice key.
    pub pins: EnrollmentNoticePins,
    /// Exact event whose wait is being evaluated.
    pub event: EnrollmentEvent,
    /// Whether this client durably sent the exact notice before observing an ack.
    pub notice_sent: bool,
    /// Verified notice acknowledgements/releases for this exact event.
    pub notices: Vec<VerifiedEnrollmentNotice>,
    /// Cancellation/replacement observations for the pending proposal.
    pub controls: Vec<EnrollmentControlEvent>,
    /// Whether every owner-controlled release factor is currently lost.
    pub lost_all_factors: bool,
}

/// Exact client-visible enrollment-wait status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnrollmentWaitStatus {
    /// The exact policy does not require a wait.
    NotRequired,
    /// The exact notice has not been durably sent.
    NotSent,
    /// Sent, but no exact independent delivery acknowledgement is present.
    AwaitingDelivery,
    /// Delivery is present; explicit owner release is still required.
    AwaitingOwnerRelease,
    /// Exact delivery and explicit owner release are both present.
    Released,
    /// The proposal was cancelled or withdrawn.
    Cancelled,
    /// The proposal was replaced by a different exact proposal.
    Replaced,
    /// Every owner factor is lost; there is no fallback release path.
    LostFactorsReadOnly,
}

/// Reduction result for one enrollment wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentWaitReport {
    /// Client-visible status.
    pub status: EnrollmentWaitStatus,
    /// Earliest exact delivery acknowledgement, when present.
    pub delivery_sequence: Option<u64>,
    /// Earliest exact owner release, when present.
    pub owner_release_sequence: Option<u64>,
    /// Terminal control event that blocks the wait, when present.
    pub terminal_control: Option<EnrollmentControlEvent>,
}

impl EnrollmentWaitReport {
    /// Whether the wait may be treated as explicitly released.
    pub const fn releasable(&self) -> bool {
        matches!(self.status, EnrollmentWaitStatus::Released)
    }
}

/// Exact enrollment-notice refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollmentNoticeError {
    /// The policy does not enable waiting, so constructing a notice would create misleading evidence.
    WaitNotEnabled,
    /// A typed public key is malformed or uses an unknown algorithm.
    MalformedTypedKey,
    /// No ordinary owner/recovery keys were supplied, so independence is not proven.
    IndependenceUnproven,
    /// The notice key overlaps an ordinary device or recovery factor by key or component.
    NoticeKeyNotIndependent,
    /// Owner release was requested after every owner factor was lost.
    LostFactorsReadOnly,
    /// Canonical wire encoding or strict decode failed.
    Wire(WireError),
    /// Canonical record encoding failed.
    Record(RecordError),
    /// Package-list canonical encoding failed.
    Endorsement(EndorsementError),
    /// A required detached package is absent.
    MissingPackage,
    /// More than one package or a wrong role/signer was offered.
    UnexpectedPackage,
    /// A package's algorithm does not match the pinned notice key.
    PackageKeyMismatch,
    /// A verified-signature witness does not bind the exact scope, payload, role or signer.
    SignatureScopeMismatch,
    /// An approval payload does not name the exact enrollment event or notice key.
    EventMismatch {
        /// Mismatching event or approval field.
        field: &'static str,
    },
    /// A notice acknowledgement was observed before the client durably sent the exact notice.
    AckBeforeSend,
    /// A replacement names the same proposal rather than a different exact proposal.
    ReplacementNotDistinct,
    /// Cancellation and replacement are claimed at the same ordering position.
    ConflictingControlEvents,
}

impl fmt::Display for EnrollmentNoticeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WaitNotEnabled => write!(f, "enrollment wait is not enabled"),
            Self::MalformedTypedKey => write!(f, "malformed typed public key"),
            Self::IndependenceUnproven => write!(f, "notice-key independence is not proven"),
            Self::NoticeKeyNotIndependent => write!(f, "notice key is not independent"),
            Self::LostFactorsReadOnly => write!(
                f,
                "owner release factors are lost; account remains read-only"
            ),
            Self::Wire(error) => write!(f, "approval wire failure: {error}"),
            Self::Record(error) => write!(f, "notice record failure: {error}"),
            Self::Endorsement(error) => write!(f, "notice endorsement failure: {error}"),
            Self::MissingPackage => write!(f, "missing independent notice package"),
            Self::UnexpectedPackage => write!(f, "unexpected notice package"),
            Self::PackageKeyMismatch => write!(f, "notice package key mismatch"),
            Self::SignatureScopeMismatch => write!(f, "notice signature scope mismatch"),
            Self::EventMismatch { field } => write!(f, "notice event mismatch in {field}"),
            Self::AckBeforeSend => write!(f, "notice acknowledgement precedes durable send"),
            Self::ReplacementNotDistinct => write!(f, "replacement proposal is not distinct"),
            Self::ConflictingControlEvents => write!(f, "conflicting terminal control events"),
        }
    }
}

impl std::error::Error for EnrollmentNoticeError {}

impl From<WireError> for EnrollmentNoticeError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl From<RecordError> for EnrollmentNoticeError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<EndorsementError> for EnrollmentNoticeError {
    fn from(error: EndorsementError) -> Self {
        Self::Endorsement(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct KeyMaterial {
    algorithm: Vec<u8>,
    #[doc(hidden)]
    pub key_id: [u8; 48],
    components: Vec<[u8; 48]>,
    profile: Profile,
}

fn malformed_key() -> EnrollmentNoticeError {
    EnrollmentNoticeError::Record(RecordError::new(RecordErrorKind::Malformed, 0))
}

#[doc(hidden)]
pub fn key_material(typed_pk: &[u8]) -> Result<KeyMaterial, EnrollmentNoticeError> {
    let mut reader = Reader::new(typed_pk);
    let algorithm = reader.b().map_err(|_| malformed_key())?.bytes.to_vec();
    let public = reader.b().map_err(|_| malformed_key())?.bytes.to_vec();
    reader.finish().map_err(|_| malformed_key())?;
    let (key_id, components) =
        typed_key_ids(&algorithm, &public).map_err(|_| EnrollmentNoticeError::MalformedTypedKey)?;
    let profile = if algorithm == ALG_STRICT {
        Profile::Strict
    } else {
        Profile::Default
    };
    Ok(KeyMaterial {
        algorithm,
        key_id,
        components,
        profile,
    })
}

fn overlaps(left: &KeyMaterial, right: &KeyMaterial) -> bool {
    left.key_id == right.key_id
        || left
            .components
            .iter()
            .any(|component| right.components.contains(component))
}

fn check_independence(
    notice: &KeyMaterial,
    exclusions: &[Vec<u8>],
) -> Result<(), EnrollmentNoticeError> {
    if exclusions.is_empty() {
        return Err(EnrollmentNoticeError::IndependenceUnproven);
    }
    for typed in exclusions {
        let other = key_material(typed)?;
        if overlaps(notice, &other) {
            return Err(EnrollmentNoticeError::NoticeKeyNotIndependent);
        }
    }
    Ok(())
}

fn encode_header(key: &KeyMaterial) -> Result<Vec<u8>, RecordError> {
    let header = SignedHeader {
        profile: key.profile,
        algorithm: key.algorithm.clone(),
        key_ids: key.components.clone(),
        profile_offset: 0,
    };
    let mut out = Vec::new();
    header.encode(&mut out)?;
    Ok(out)
}

fn encode_approval(
    key: &KeyMaterial,
    event: &EnrollmentEvent,
    decision: NoticeDecision,
) -> Result<Vec<u8>, EnrollmentNoticeError> {
    let mut out = APPROVAL_TAG.to_vec();
    out.extend_from_slice(&encode_header(key)?);
    put_b(&mut out, &event.domain)?;
    put_b(&mut out, &event.identity_log)?;
    put_b(&mut out, &event.account)?;
    put_b(&mut out, &key.key_id)?;
    put_u64(&mut out, event.policy_epoch);
    put_b(&mut out, &event.proposal.0)?;
    put_b(&mut out, &event.proposal.1)?;
    put_u64(&mut out, event.generation);
    put_u64(&mut out, 4);
    put_u64(
        &mut out,
        match decision.approval_decision() {
            Decision::Approve => 1,
            Decision::Cancel => 2,
            Decision::Delivered => 3,
            Decision::OwnerRelease => 4,
        },
    );
    pqvcs_server_foundation::rec_codec::check_record_size(&out)?;
    Ok(out)
}

fn challenge_input(
    pins: &EnrollmentNoticePins,
    event: &EnrollmentEvent,
    header: &[u8],
    signer: [u8; 48],
    subject: &[u8],
) -> Result<Vec<u8>, RecordError> {
    let ctx = Ctx {
        domain: event.domain,
        journal: pins.journal,
        repo: None,
        target_log: event.identity_log,
        policy_epoch: event.policy_epoch,
    };
    let mut out = AUTH_INPUT_PREFIX.to_vec();
    out.extend_from_slice(header);
    ctx.encode(&mut out)?;
    put_u64(&mut out, 1);
    put_b(&mut out, APPROVAL_TAG)?;
    put_u64(&mut out, Role::IndependentNotice.code());
    put_b(&mut out, &signer)?;
    put_b(&mut out, subject)?;
    put_b(&mut out, &pins.prior_policy)?;
    Ok(out)
}

/// Builds one canonical notice approval and its detached signing challenge.
///
/// Owner-release construction fails closed when all owner release factors are
/// lost. Delivery construction remains available so the client can represent
/// the lost-factor state accurately instead of silently falling back to a
/// device key.
pub fn build_enrollment_notice(
    input: EnrollmentNoticeInput,
) -> Result<EnrollmentNoticeChallenge, EnrollmentNoticeError> {
    if !input.pins.wait_enabled {
        return Err(EnrollmentNoticeError::WaitNotEnabled);
    }
    if input.decision == NoticeDecision::OwnerRelease && input.lost_all_factors {
        return Err(EnrollmentNoticeError::LostFactorsReadOnly);
    }
    let notice = key_material(&input.pins.notice_typed_pk)?;
    check_independence(&notice, &input.independence_exclusions)?;
    let subject_payload = encode_approval(&notice, &input.event, input.decision)?;
    let authorizers = [(notice.key_id, ApprovalRole::Notice)];
    let pin = ApprovalPin {
        domain: input.event.domain,
        identity_log: input.event.identity_log,
        account: input.event.account,
        proposal: (&input.event.proposal.0, &input.event.proposal.1),
        generation: input.event.generation,
        authorizers: &authorizers,
    };
    let approval = decode_approval(
        &subject_payload,
        ApprovalCarrier::IdentityLog,
        &ProfileSet::all(),
        &pin,
    )?;
    let header = encode_header(&notice)?;
    let signing_input = challenge_input(
        &input.pins,
        &input.event,
        &header,
        notice.key_id,
        &subject_payload,
    )?;
    Ok(EnrollmentNoticeChallenge {
        scope: EnrollmentNoticeScope::new(&input.pins, &input.event),
        subject_payload,
        approval,
        role: Role::IndependentNotice,
        signer: notice.key_id,
        algorithm: notice.algorithm,
        signing_input,
        decision: input.decision,
    })
}

impl EnrollmentNoticeChallenge {
    /// Binds the exact detached package for this challenge.
    ///
    /// This is structural validation only. The caller must cryptographically
    /// verify the signature over `signing_input` before treating the package as
    /// evidence.
    pub fn bind_packages(
        &self,
        packages: &[Package],
    ) -> Result<EnrollmentNoticeSubmission, EnrollmentNoticeError> {
        if packages.len() != 1 {
            return Err(if packages.is_empty() {
                EnrollmentNoticeError::MissingPackage
            } else {
                EnrollmentNoticeError::UnexpectedPackage
            });
        }
        let package = packages
            .first()
            .ok_or(EnrollmentNoticeError::MissingPackage)?;
        if package.role != self.role || package.signer.to_array() != self.signer {
            return Err(EnrollmentNoticeError::UnexpectedPackage);
        }
        if package.sig_alg != self.algorithm {
            return Err(EnrollmentNoticeError::PackageKeyMismatch);
        }
        let encoded = encode_packages(packages)?;
        Ok(EnrollmentNoticeSubmission {
            challenge: self.clone(),
            package: package.clone(),
            encoded_packages: encoded,
        })
    }
}

/// Verifies the exact binding of one cryptographically verified notice.
///
/// The approval decoder enforces the approval/v2 grammar. This function adds
/// the client-side exactness checks: pinned independent key, signed-header
/// shape, domain/log/account/proposal/generation, detached role-7 scope and
/// notice-only decision.
pub fn verify_enrollment_notice(
    pins: &EnrollmentNoticePins,
    event: &EnrollmentEvent,
    verified: VerifiedNoticeSignature<'_>,
    sequence: u64,
) -> Result<VerifiedEnrollmentNotice, EnrollmentNoticeError> {
    let notice = key_material(&pins.notice_typed_pk)?;
    let expected_scope = EnrollmentNoticeScope::new(pins, event);
    if verified.role != Role::IndependentNotice
        || verified.signer != notice.key_id
        || verified.scope != &expected_scope
    {
        return Err(EnrollmentNoticeError::SignatureScopeMismatch);
    }
    let authorizers = [(notice.key_id, ApprovalRole::Notice)];
    let pin = ApprovalPin {
        domain: event.domain,
        identity_log: event.identity_log,
        account: event.account,
        proposal: (&event.proposal.0, &event.proposal.1),
        generation: event.generation,
        authorizers: &authorizers,
    };
    let approval = decode_approval(
        verified.subject_payload,
        ApprovalCarrier::IdentityLog,
        &ProfileSet::all(),
        &pin,
    )?;
    if approval.approver != notice.key_id {
        return Err(EnrollmentNoticeError::EventMismatch { field: "approver" });
    }
    if approval.header.algorithm != notice.algorithm || approval.header.key_ids != notice.components
    {
        return Err(EnrollmentNoticeError::EventMismatch { field: "header" });
    }
    if approval.domain != event.domain {
        return Err(EnrollmentNoticeError::EventMismatch { field: "domain" });
    }
    if approval.identity_log != event.identity_log {
        return Err(EnrollmentNoticeError::EventMismatch {
            field: "identityLog",
        });
    }
    if approval.account != event.account {
        return Err(EnrollmentNoticeError::EventMismatch { field: "account" });
    }
    if approval.epoch != event.policy_epoch {
        return Err(EnrollmentNoticeError::EventMismatch { field: "epoch" });
    }
    if approval.proposal != event.proposal {
        return Err(EnrollmentNoticeError::EventMismatch { field: "proposal" });
    }
    if approval.generation != event.generation {
        return Err(EnrollmentNoticeError::EventMismatch {
            field: "generation",
        });
    }
    let Some(decision) = NoticeDecision::from_approval(approval.decision) else {
        return Err(EnrollmentNoticeError::EventMismatch { field: "decision" });
    };
    Ok(VerifiedEnrollmentNotice {
        event: event.clone(),
        decision,
        signer: notice.key_id,
        sequence,
    })
}

fn valid_replacement(id: &(Vec<u8>, Vec<u8>)) -> bool {
    (id.0 == b"sha384" && id.1.len() == 48) || (id.0 == b"sha512" && id.1.len() == 64)
}

fn terminal_control(
    event: &EnrollmentEvent,
    controls: &[EnrollmentControlEvent],
) -> Result<Option<EnrollmentControlEvent>, EnrollmentNoticeError> {
    let mut terminal: Option<EnrollmentControlEvent> = None;
    for control in controls {
        if let EnrollmentControlKind::Replaced { replacement } = &control.kind {
            if replacement == &event.proposal {
                return Err(EnrollmentNoticeError::ReplacementNotDistinct);
            }
            if !valid_replacement(replacement) {
                return Err(EnrollmentNoticeError::EventMismatch {
                    field: "replacement",
                });
            }
        }
        if let Some(existing) = terminal.as_ref() {
            if existing.sequence == control.sequence {
                return Err(EnrollmentNoticeError::ConflictingControlEvents);
            }
            if control.sequence < existing.sequence {
                terminal = Some(control.clone());
            }
        } else {
            terminal = Some(control.clone());
        }
    }
    Ok(terminal)
}

/// Reduces the exact client-visible state of one enrollment wait.
///
/// The reducer never treats delivery as consent. Both an exact delivery
/// acknowledgement and an explicit exact owner release must be present before
/// the report is `Released`. Cancellation or replacement is terminal even when
/// delivery and release copies are replayed afterwards. A current lost-all-
/// factors state is read-only even if a delivered notice exists: there is no
/// ordinary-device fallback for owner release.
pub fn evaluate_enrollment_wait(
    input: EnrollmentWaitInput,
) -> Result<EnrollmentWaitReport, EnrollmentNoticeError> {
    if !input.pins.wait_enabled {
        return Ok(EnrollmentWaitReport {
            status: EnrollmentWaitStatus::NotRequired,
            delivery_sequence: None,
            owner_release_sequence: None,
            terminal_control: None,
        });
    }
    let notice = key_material(&input.pins.notice_typed_pk)?;
    let mut delivery = None;
    let mut release = None;
    for item in &input.notices {
        if item.event != input.event {
            return Err(EnrollmentNoticeError::EventMismatch { field: "event" });
        }
        if item.signer != notice.key_id {
            return Err(EnrollmentNoticeError::EventMismatch { field: "signer" });
        }
        match item.decision {
            NoticeDecision::Delivered => {
                if delivery.is_none_or(|sequence| item.sequence < sequence) {
                    delivery = Some(item.sequence);
                }
            }
            NoticeDecision::OwnerRelease => {
                if release.is_none_or(|sequence| item.sequence < sequence) {
                    release = Some(item.sequence);
                }
            }
        }
    }
    if !input.notice_sent && (delivery.is_some() || release.is_some()) {
        return Err(EnrollmentNoticeError::AckBeforeSend);
    }
    let terminal = terminal_control(&input.event, &input.controls)?;
    let status = if input.lost_all_factors {
        EnrollmentWaitStatus::LostFactorsReadOnly
    } else if let Some(control) = terminal.as_ref() {
        match control.kind {
            EnrollmentControlKind::Cancelled => EnrollmentWaitStatus::Cancelled,
            EnrollmentControlKind::Replaced { .. } => EnrollmentWaitStatus::Replaced,
        }
    } else if !input.notice_sent {
        EnrollmentWaitStatus::NotSent
    } else if delivery.is_none() {
        EnrollmentWaitStatus::AwaitingDelivery
    } else if release.is_none() {
        EnrollmentWaitStatus::AwaitingOwnerRelease
    } else {
        EnrollmentWaitStatus::Released
    };
    Ok(EnrollmentWaitReport {
        status,
        delivery_sequence: delivery,
        owner_release_sequence: release,
        terminal_control: terminal,
    })
}
