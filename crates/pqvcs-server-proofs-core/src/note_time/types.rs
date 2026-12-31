use std::collections::BTreeSet;
use std::fmt;

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{RecordError, TypedId};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::identity_replay::{KeyIdDerivation, NativeDigest};
use pqvcs_server_identity::identity_v2::{self};
use pqvcs_server_identity::verify::{FreshnessStatus, TimeTier, WitnessQuorumStatus};
use pqvcs_server_ops_core::bound_time::BoundTimeError;
use pqvcs_server_proofs_custody::external_pin::PinFile;
use pqvcs_server_proofs_custody::intake_fence::{DenyPackage, VerifyError};
use pqvcs_wire::capsule::Capsule;
use pqvcs_wire::signer_roster::Roster;

use super::codec::{PublicationNoteRole, TimeMaterial};
use super::parser::ParsedPublicationNote;

/// Cryptographic verification boundary for C2SP notes.
///
/// Implementations return the exact distinct verifier-key byte strings whose
/// known signatures verify over `note_text`.  Unknown signatures are ignored
/// by the implementation as C2SP requires.  `None` means the note is malformed
/// at the signature layer or a known-key signature failed; the verifier never
/// returns keys for unverified signatures.  This module performs the roster
/// and publisher binding itself.
pub trait NoteSignatureVerifier: fmt::Debug {
    /// Verifies the signature lines in `signed_note` over exact `note_text`.
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>>;
}

impl<F> NoteSignatureVerifier for F
where
    F: Fn(&[u8], &[u8]) -> Option<Vec<Vec<u8>>> + fmt::Debug,
{
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        self(note_text, signed_note)
    }
}

/// Cryptographic verification boundary for monitor tickets and intake responses.
///
/// The payload bytes carry their own `ord/ticket/1\0` or `ord/intake/1\0`
/// context.  Return `Some(true)` for valid, `Some(false)` for invalid, and
/// `None` when the algorithm is unavailable.
pub trait MonitorSignatureVerifier: fmt::Debug {
    /// Verifies one operational signature over exact payload bytes.
    fn verify_monitor_signature(
        &self,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool>;
}

impl<F> MonitorSignatureVerifier for F
where
    F: Fn(&[u8], &[u8], &[u8]) -> Option<bool> + fmt::Debug,
{
    fn verify_monitor_signature(
        &self,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        self(payload, algorithm, signature)
    }
}

/// Verification boundary for one decoded identity stop request and its detached packages.
///
/// Implementations must check the cryptographic detached packages over the exact
/// scoped signing input and the caller-verified issue-cut authority facts. Returning
/// true merely because the payload hashes correctly is a verifier bug: the payload
/// digest is already checked by this module before this boundary is invoked.
pub trait StopRequestVerifier: fmt::Debug {
    /// Verifies the exact stop payload, decoded request, detached packages and context.
    fn verify_stop_request(
        &self,
        payload_bytes: &[u8],
        request: &identity_v2::IdentityV2,
        packages: &[DenyPackage],
        need: &StopEvidenceNeed,
        account: [u8; 16],
        lineage: [u8; 16],
    ) -> bool;
}

impl<F> StopRequestVerifier for F
where
    F: Fn(
            &[u8],
            &identity_v2::IdentityV2,
            &[DenyPackage],
            &StopEvidenceNeed,
            [u8; 16],
            [u8; 16],
        ) -> bool
        + fmt::Debug,
{
    fn verify_stop_request(
        &self,
        payload_bytes: &[u8],
        request: &identity_v2::IdentityV2,
        packages: &[DenyPackage],
        need: &StopEvidenceNeed,
        account: [u8; 16],
        lineage: [u8; 16],
    ) -> bool {
        self(payload_bytes, request, packages, need, account, lineage)
    }
}

/// Verification boundary for publication-log coverage of the checkpoints that
/// supplied signed time brackets.
///
/// Sections 9/10 are outside this module. An implementation of this trait must
/// use their verified inclusion/publication proof results and key them to the
/// exact covering note tree; a structural note match or a bare boolean supplied
/// by the proof composer is not sufficient. Returning false keeps the time tier
/// unknown rather than rejecting otherwise valid section-8 evidence.
pub trait PublicationCoverageVerifier: fmt::Debug {
    /// Whether `covering_note` verifiably covers every checkpoint relied on by
    /// `time_bindings`.
    fn covers_time_checkpoints(
        &self,
        covering_note: &ParsedPublicationNote,
        time_bindings: &[TimeBinding],
    ) -> bool;
}

impl<F> PublicationCoverageVerifier for F
where
    F: Fn(&ParsedPublicationNote, &[TimeBinding]) -> bool + fmt::Debug,
{
    fn covers_time_checkpoints(
        &self,
        covering_note: &ParsedPublicationNote,
        time_bindings: &[TimeBinding],
    ) -> bool {
        self(covering_note, time_bindings)
    }
}

/// Exact time evidence expected for one relied-on `timeRef`.
///
/// `predecessor_ms` and `closing_ms` are the signed previous/closing checkpoint
/// claims selected by the caller.  The time blob must lie inside that closed
/// signed bracket in addition to being internally non-decreasing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeBinding {
    /// Raw native digest carried by the envelope `timeRef`.
    pub time_ref: Vec<u8>,
    /// Exact policy payload ID expected for the group.
    pub policy: TypedId,
    /// Exact policy epoch expected for the group.
    pub policy_epoch: u64,
    /// Signed predecessor checkpoint claim, milliseconds.
    pub predecessor_ms: u64,
    /// Signed closing checkpoint claim, milliseconds.
    pub closing_ms: u64,
}

/// Caller-verified issue-cut facts for the exact stop request whose intake
/// evidence is required.
///
/// These are typed replay facts, not claims copied from the capsule. The
/// historical issue head and issue policy are deliberately distinct from the
/// current freshness cut and response policy carried directly by
/// [`FreshnessNeed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopEvidenceNeed {
    /// Identity log in which the stop request was issued.
    pub identity_log: [u8; 16],
    /// Exact native object ID of the unsigned stop payload.
    pub stop_payload: TypedId,
    /// Exact historical issue journal head committed in the intake leaf.
    pub issue_j_head: TypedId,
    /// Exact policy governing the stop request at its issue cut.
    pub issue_policy: TypedId,
    /// Target generation signed by the stop request.
    pub expected_generation: u64,
    /// Target Key_ID signed by the stop request.
    pub target_key: [u8; 48],
}

/// Live freshness challenge and caller-supplied evaluation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessNeed {
    /// Account whose intake tree is queried.
    pub account: [u8; 16],
    /// Exact stopped lineage.
    pub lineage: [u8; 16],
    /// Outstanding one-use nonce.
    pub nonce: [u8; 16],
    /// Exact journal head ID.
    pub j_head: TypedId,
    /// Exact journal cut size.
    pub cut_size: u64,
    /// Exact journal cut root.
    pub cut_root: TypedId,
    /// Exact governing policy.
    pub policy: TypedId,
    /// Nonce expiration, milliseconds.
    pub expires_ms: u64,
    /// Lower bound of the checking client's trusted UTC/POSIX now interval.
    pub now_lo_ms: u64,
    /// Upper bound of the checking client's trusted UTC/POSIX now interval.
    pub now_hi_ms: u64,
    /// Policy freshness threshold delta in milliseconds.
    pub max_age_ms: u64,
    /// Trusted intake-tree size that the response must equal or extend.
    pub trusted_intake_size: u64,
    /// Trusted intake-tree root that the response must equal or extend.
    pub trusted_intake_root: TypedId,
    /// Exact stop evidence required for the challenged lineage.
    pub stop: StopEvidenceNeed,
}

/// A root-transition stage that must be witnessed by one variant-7 note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransitionNoteNeed {
    /// Root-transition sequence.
    pub transition_seq: u64,
    /// Required stage, 1 or 2.
    pub stage: u64,
    /// Tree size of the exact checkpoint that must witness this stage.
    pub tree_size: u64,
    /// Root of the exact checkpoint that must witness this stage.
    pub root: [u8; 32],
}

/// Inputs to section-8 observer validation.
pub struct NoteTimeInput<'a> {
    /// Decoded capsule whose section 8 is read.
    pub capsule: &'a Capsule<'a>,
    /// Independently installed external pin.
    pub pin: &'a PinFile,
    /// Profiles active in the authority domain.
    pub profiles: &'a ProfileSet,
    /// C2SP note signature verifier.
    pub notes: &'a dyn NoteSignatureVerifier,
    /// Monitor operational signature verifier.
    pub monitor_signatures: &'a dyn MonitorSignatureVerifier,
    /// Stop-request detached-signature and authority verifier.
    pub stop_requests: &'a dyn StopRequestVerifier,
    /// Verified publication coverage boundary; absent coverage cannot raise the time tier.
    pub publication_coverage: Option<&'a dyn PublicationCoverageVerifier>,
    /// Native digest implementation for `pin.native_hash`.
    pub native: &'a dyn NativeDigest,
    /// Key_ID derivation for monitor typed keys.
    pub keys: &'a dyn KeyIdDerivation,
    /// SHA-256 digest of the trusted prior unsigned publication note, if warm.
    pub prior_publication: Option<[u8; 32]>,
    /// Every relied-on time reference in journal/log order, with its exact policy/epoch
    /// and signed close bracket.
    pub time_bindings: &'a [TimeBinding],
    /// Outstanding freshness challenge; absent for historical replay.
    pub freshness: Option<FreshnessNeed>,
    /// Root-transition stages whose notes are relied on by the caller.
    pub transition_needs: &'a [TransitionNoteNeed],
}

impl fmt::Debug for NoteTimeInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoteTimeInput")
            .field("prior_publication", &self.prior_publication)
            .field("time_bindings", &self.time_bindings)
            .field("freshness", &self.freshness)
            .field("transition_needs", &self.transition_needs)
            .finish_non_exhaustive()
    }
}

/// A publication note after structural, publisher and roster validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPublicationNote {
    /// Note role.
    pub role: PublicationNoteRole,
    /// Parsed note text and digest.
    pub note: ParsedPublicationNote,
    /// Distinct roster operators with at least one verified key.
    pub operators: BTreeSet<[u8; 16]>,
    /// Distinct-operator quorum status.
    pub quorum: WitnessQuorumStatus,
}

/// A time blob matched to at least one relied-on `timeRef`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTimeMaterial {
    /// Native digest opening the blob.
    pub time_ref: Vec<u8>,
    /// Decoded immutable time material.
    pub material: TimeMaterial,
    /// Validated `[prev_ms, close_ms]` interval.
    pub interval: TimeIntervalMs,
    /// Number of bindings satisfied by this exact blob.
    pub uses: usize,
}

/// A verified root-transition stage note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransitionNote {
    /// Root-transition sequence.
    pub transition_seq: u64,
    /// Witnessed stage.
    pub stage: u64,
    /// Verified note.
    pub note: VerifiedPublicationNote,
}

/// The section-8 observer assessment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNoteTime {
    /// Native-hash digest binding the manifest and exact sections 3, 4 and 8
    /// of the capsule whose observer evidence verified.
    pub capsule_binding: TypedId,
    /// Pinned roster decoded from the exact pinned bytes.
    pub roster: Roster,
    /// Covering publication note.
    pub covering_note: VerifiedPublicationNote,
    /// Prior publication note when extending a warm pin.
    pub prior_note: Option<VerifiedPublicationNote>,
    /// Root-transition notes matched to caller needs.
    pub transition_notes: Vec<VerifiedTransitionNote>,
    /// Time blobs matched to relied-on references.
    pub time_materials: Vec<VerifiedTimeMaterial>,
    /// Relied-on time references with no matching blob.
    pub missing_time_refs: Vec<Vec<u8>>,
    /// Covering-note distinct-operator quorum status.
    pub witness_quorum: WitnessQuorumStatus,
    /// Live freshness status; never raised by omitted evidence.
    pub freshness: FreshnessStatus,
    /// Output time tier; never raised by omitted time or witness evidence.
    pub time_tier: TimeTier,
}

/// Why section-8 observer validation failed.
#[derive(Debug)]
pub enum NoteTimeError {
    /// A wire/record grammar failure with an exact item-relative offset.
    Codec(RecordError),
    /// The C2SP note is structurally invalid.
    InvalidNote {
        /// Logical note field.
        field: &'static str,
        /// Item-relative or semantic offset.
        offset: usize,
    },
    /// A note signature was malformed or failed verification.
    InvalidNoteSignature,
    /// A monitor ticket or intake response signature was invalid.
    InvalidMonitorSignature,
    /// A required singleton or caller-needed item is absent.
    MissingItem {
        /// Missing variant or semantic item class.
        variant: u64,
    },
    /// Evidence is present although the proof does not or may not use it.
    UnexpectedItem {
        /// Unexpected variant or semantic item class.
        variant: u64,
    },
    /// Canonical `(variant, exact body bytes)` ordering failed.
    Ordering {
        /// Zero-based section item position.
        index: usize,
    },
    /// Two values pinned to one another differ.
    ScopeMismatch {
        /// Logical field.
        field: &'static str,
        /// Item-relative or semantic offset.
        offset: usize,
    },
    /// The publisher's exact pinned key did not sign the note.
    PublisherMissing,
    /// A verified note key is neither the publisher nor a roster operator key.
    UnknownNoteSigner,
    /// A verified signer key was repeated by the crypto boundary.
    DuplicateNoteSigner,
    /// A prior note does not match the warm prior publication pin.
    PriorPublicationMismatch,
    /// A publication pin or ordered time sample moves backwards.
    MonotonicityViolation {
        /// Logical field moving backwards.
        field: &'static str,
    },
    /// The native digest implementation was unavailable or returned a bad width.
    NativeHashUnavailable,
    /// Two different time blobs have the same native digest.
    NativeHashMismatch,
    /// Time material failed bracket validation.
    BoundTime(BoundTimeError),
    /// A relied-on time blob is not used by any binding.
    UnusedTimeMaterial,
    /// Monitor/intake verification failed.
    Intake(VerifyError),
    /// Required stop evidence is absent.
    MissingStopEvidence,
    /// Stop bytes, detached packages or issue-cut authority validation failed.
    InvalidStopEvidence,
    /// A note required for a transition stage did not meet distinct-operator quorum.
    WitnessQuorumNotMet,
    /// A roster codec/admission/publisher check failed.
    Roster(RecordError),
}

impl NoteTimeError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Codec(error) | Self::Roster(error) => error.kind.code(),
            Self::InvalidNote { .. } => "ERR_NOTE_TIME_INVALID_NOTE",
            Self::InvalidNoteSignature => "ERR_NOTE_TIME_INVALID_NOTE_SIGNATURE",
            Self::InvalidMonitorSignature => "ERR_NOTE_TIME_INVALID_MONITOR_SIGNATURE",
            Self::MissingItem { .. } => "ERR_NOTE_TIME_MISSING_ITEM",
            Self::UnexpectedItem { .. } => "ERR_NOTE_TIME_UNEXPECTED_ITEM",
            Self::Ordering { .. } => "ERR_NOTE_TIME_ORDERING",
            Self::ScopeMismatch { .. } => "ERR_NOTE_TIME_SCOPE_MISMATCH",
            Self::PublisherMissing => "ERR_NOTE_TIME_PUBLISHER_MISSING",
            Self::UnknownNoteSigner => "ERR_NOTE_TIME_UNKNOWN_SIGNER",
            Self::DuplicateNoteSigner => "ERR_NOTE_TIME_DUPLICATE_SIGNER",
            Self::PriorPublicationMismatch => "ERR_NOTE_TIME_PRIOR_PUBLICATION_MISMATCH",
            Self::MonotonicityViolation { .. } => "ERR_NOTE_TIME_MONOTONICITY_VIOLATION",
            Self::NativeHashUnavailable => "ERR_NOTE_TIME_NATIVE_HASH_UNAVAILABLE",
            Self::NativeHashMismatch => "ERR_NOTE_TIME_NATIVE_HASH_MISMATCH",
            Self::BoundTime(error) => error.code(),
            Self::UnusedTimeMaterial => "ERR_NOTE_TIME_UNUSED_TIME_MATERIAL",
            Self::Intake(_) => "ERR_NOTE_TIME_INTAKE_EVIDENCE",
            Self::MissingStopEvidence => "ERR_NOTE_TIME_MISSING_STOP_EVIDENCE",
            Self::InvalidStopEvidence => "ERR_NOTE_TIME_INVALID_STOP_EVIDENCE",
            Self::WitnessQuorumNotMet => "ERR_NOTE_TIME_WITNESS_QUORUM_NOT_MET",
        }
    }
}

impl fmt::Display for NoteTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) | Self::Roster(error) => write!(f, "{error}"),
            Self::InvalidNote { field, offset } => {
                write!(f, "invalid publication note in {field} at byte {offset}")
            }
            Self::InvalidNoteSignature => f.write_str("publication note signature invalid"),
            Self::InvalidMonitorSignature => f.write_str("monitor evidence signature invalid"),
            Self::MissingItem { variant } => write!(f, "section-8 variant {variant} missing"),
            Self::UnexpectedItem { variant } => write!(f, "section-8 variant {variant} unused"),
            Self::Ordering { index } => {
                write!(f, "section-8 canonical order fails at item {index}")
            }
            Self::ScopeMismatch { field, offset } => {
                write!(f, "scope mismatch in {field} at byte {offset}")
            }
            Self::PublisherMissing => f.write_str("publisher key did not sign the note"),
            Self::UnknownNoteSigner => f.write_str("note signer is not pinned"),
            Self::DuplicateNoteSigner => f.write_str("note signer key repeated"),
            Self::PriorPublicationMismatch => f.write_str("prior note does not match its pin"),
            Self::MonotonicityViolation { field } => {
                write!(f, "monotonicity violation in {field}")
            }
            Self::NativeHashUnavailable => f.write_str("native hash unavailable or wrong width"),
            Self::NativeHashMismatch => f.write_str("conflicting time blobs share a native digest"),
            Self::BoundTime(error) => write!(f, "{error}"),
            Self::UnusedTimeMaterial => f.write_str("time material is not relied on"),
            Self::Intake(error) => write!(f, "{error}"),
            Self::MissingStopEvidence => f.write_str("required stop evidence missing"),
            Self::InvalidStopEvidence => f.write_str("stop evidence invalid"),
            Self::WitnessQuorumNotMet => f.write_str("witness quorum not met"),
        }
    }
}

impl std::error::Error for NoteTimeError {}

impl From<RecordError> for NoteTimeError {
    fn from(value: RecordError) -> Self {
        Self::Codec(value)
    }
}
