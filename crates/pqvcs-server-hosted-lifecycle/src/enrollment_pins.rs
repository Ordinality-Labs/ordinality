//! Enrollment and durable client trust pins (M4 task 4.12).
//!
//! This module owns the sans-I/O transition rules for the per-remote trust pin
//! tuple and the first-land enrollment gate. The complete static tuple is the
//! independently installed [`PinFile`]: origin, root bytes/id/profile, genesis
//! payload ID, region, owner, initial recovery/policy hashes, roster hash,
//! publisher key, write floor and legacy pins. Dynamic verified facts (policy
//! epoch/digest, current write floor and verified heads) are stored in the
//! same canonical record. There are deliberately no field setters: every
//! transition constructs and validates a complete successor, and publication
//! uses the storage compare-and-publish primitive. A partial tuple therefore
//! cannot become the trusted state.
//!
//! First contact is explicit. [`PinAssurance::FirstContactUnconfirmed`] is a
//! labelled view only and never authorizes a write. Confirmation compares the
//! complete independent pin byte-for-byte; a different server, restore, slug,
//! URL or mutually consistent attacker bundle is a mismatch, not a repin.
//! Later advances preserve the static pin exactly, keep every prior verified
//! head, and enforce monotone size/floor/policy epoch ordering. A rollback or
//! same-size root change is refused before any state or storage mutation.
//!
//! The first-land gate treats `.ord/signers/` material as lookup material
//! only. Its public typed key is resolved against the exact replayed identity
//! pre-state; absent, pending, suspended, expired or revoked keys have no
//! landing power. Even an active key must present a fresh PoP over the exact
//! domain/repo/account/lineage/epoch/nonce scope before the first land. The
//! API carries only public key bytes and signatures. Private key material is
//! neither modeled nor accepted.

use std::fmt;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, Reader, RecordError, RecordErrorKind, TypedId,
};
use pqvcs_server_foundation::storage::{
    PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_identity::certificate_lifecycle::typed_key_ids;
use pqvcs_server_identity::identity_replay::{Prestate, PURPOSE_LAND};
use pqvcs_server_identity::lineage_stop::LineageStatus;
use pqvcs_server_proofs_custody::external_pin::PinFile;

/// Exact local record tag, including its terminal NUL.
pub const TAG: &[u8] = b"pqvcs/enrollment-pins/v1\0";
/// Domain-separated first-enrollment PoP context.
pub const POP_CONTEXT: &[u8] = b"ord/enroll-pop/1\0";
/// Smallest canonical verified-head item (`D||U||ID(sha384)`).
const MIN_HEAD_BYTES: usize = 90;

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn scope(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::ScopeMismatch, at)
}

fn monotonic(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::MonotonicityViolation, at)
}

/// Trust assurance of one first-contact view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PinAssurance {
    /// Explicit TOFU view. It is not independent assurance and grants no writes.
    FirstContactUnconfirmed,
    /// Independently confirmed or installed pin.
    Pinned,
}

impl PinAssurance {
    fn from_wire(value: u64, at: usize) -> Result<Self, RecordError> {
        match value {
            1 => Ok(Self::FirstContactUnconfirmed),
            2 => Ok(Self::Pinned),
            _ => Err(invalid(at)),
        }
    }

    const fn wire(self) -> u64 {
        match self {
            Self::FirstContactUnconfirmed => 1,
            Self::Pinned => 2,
        }
    }
}

/// One verified remote log head pinned by the client.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VerifiedHead {
    /// Log whose head was verified.
    pub log: [u8; 16],
    /// Verified tree size or sequence position.
    pub size: u64,
    /// Verified root at exactly `size`.
    pub root: TypedId,
}

/// Complete canonical trust-pin state for one remote binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentPins {
    #[doc(hidden)]
    pub assurance: PinAssurance,
    #[doc(hidden)]
    pub pin: PinFile,
    #[doc(hidden)]
    pub policy_epoch: u64,
    policy_digest: [u8; 48],
    #[doc(hidden)]
    pub write_floor: u64,
    heads: Vec<VerifiedHead>,
}

/// Complete successor facts for an atomic pin advance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinAdvance {
    /// Replay/policy epoch at the verified head.
    pub policy_epoch: u64,
    /// Digest of the exact policy at `policy_epoch`.
    pub policy_digest: [u8; 48],
    /// Monotonic minimum authoritative write floor.
    pub write_floor: u64,
    /// Complete verified-head set, not a partial update.
    pub heads: Vec<VerifiedHead>,
}

/// Exact failure of pin transition, publication or first-land admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollmentPinError {
    /// Canonical record or typed-key decoding failed.
    Record(RecordError),
    /// Storage compare-and-publish failed.
    Storage(StorageFailure),
    /// The view is explicit unconfirmed TOFU and cannot authorize writes.
    UnconfirmedFirstContact,
    /// An established remote binding has no complete pin record.
    MissingPin,
    /// A complete independent pin or verified fact differs from the established pin.
    PinMismatch {
        /// Mismatching field.
        field: &'static str,
    },
    /// A successor removes or rewinds a monotone fact.
    Rollback {
        /// Rewound field.
        field: &'static str,
    },
    /// The lookup key is not enrolled in the exact replayed pre-state.
    KeyNotEnrolled {
        /// Derived typed Key_ID.
        key: [u8; 48],
    },
    /// The key exists only as a pending enrollment and has no rights.
    PendingKey {
        /// Derived typed Key_ID.
        key: [u8; 48],
    },
    /// The enrolled lineage is suspended, expired or revoked.
    InactiveKey {
        /// Derived typed Key_ID.
        key: [u8; 48],
    },
    /// The enrolled facts do not match the exact first-land scope.
    KeyScopeMismatch {
        /// Mismatching scope field.
        field: &'static str,
    },
    /// The key lacks the signed landing purpose or the acceptance interval is outside validity.
    LandingNotAuthorized {
        /// Derived typed Key_ID.
        key: [u8; 48],
    },
    /// The PoP signature did not verify over the exact enrollment scope.
    PopInvalid {
        /// Derived typed Key_ID.
        key: [u8; 48],
    },
}

impl EnrollmentPinError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Record(error) => error.kind.code(),
            Self::Storage(failure) => failure.code(),
            Self::UnconfirmedFirstContact => "ERR_ENROLLMENT_PIN_UNCONFIRMED_TOFU",
            Self::MissingPin => "ERR_ENROLLMENT_PIN_MISSING",
            Self::PinMismatch { .. } => "ERR_ENROLLMENT_PIN_MISMATCH",
            Self::Rollback { .. } => "ERR_ENROLLMENT_PIN_ROLLBACK",
            Self::KeyNotEnrolled { .. } => "ERR_ENROLLMENT_KEY_NOT_ENROLLED",
            Self::PendingKey { .. } => "ERR_ENROLLMENT_KEY_PENDING",
            Self::InactiveKey { .. } => "ERR_ENROLLMENT_KEY_INACTIVE",
            Self::KeyScopeMismatch { .. } => "ERR_ENROLLMENT_KEY_SCOPE_MISMATCH",
            Self::LandingNotAuthorized { .. } => "ERR_ENROLLMENT_LAND_NOT_AUTHORIZED",
            Self::PopInvalid { .. } => "ERR_ENROLLMENT_POP_INVALID",
        }
    }
}

impl fmt::Display for EnrollmentPinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(error) => write!(f, "{}", error),
            Self::Storage(failure) => write!(f, "{}", failure),
            Self::PinMismatch { field } => write!(f, "{} in {field}", self.code()),
            Self::Rollback { field } => write!(f, "{} in {field}", self.code()),
            Self::KeyNotEnrolled { key }
            | Self::PendingKey { key }
            | Self::InactiveKey { key }
            | Self::LandingNotAuthorized { key }
            | Self::PopInvalid { key } => write!(f, "{} for key {:02x?}", self.code(), key),
            Self::KeyScopeMismatch { field } => write!(f, "{} in {field}", self.code()),
            Self::UnconfirmedFirstContact | Self::MissingPin => write!(f, "{}", self.code()),
        }
    }
}

impl std::error::Error for EnrollmentPinError {}

impl From<RecordError> for EnrollmentPinError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<StorageFailure> for EnrollmentPinError {
    fn from(error: StorageFailure) -> Self {
        Self::Storage(error)
    }
}

fn valid_heads(heads: &[VerifiedHead]) -> bool {
    !heads.is_empty()
        && heads.windows(2).all(|pair| {
            pair.first()
                .is_some_and(|left| pair.last().is_some_and(|right| left.log < right.log))
        })
}

fn encode_heads(out: &mut Vec<u8>, heads: &[VerifiedHead]) -> Result<(), RecordError> {
    put_n(out, heads.len())?;
    for head in heads {
        put_b(out, &head.log)?;
        put_u64(out, head.size);
        put_id(out, &head.root)?;
    }
    Ok(())
}

fn decode_heads(r: &mut Reader<'_>) -> Result<Vec<VerifiedHead>, RecordError> {
    let count = r.count(MIN_HEAD_BYTES)?;
    let mut heads = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let at = r.pos();
        let log = r.d()?;
        let size = r.u64()?;
        let root = r.id()?;
        if heads
            .last()
            .is_some_and(|last: &VerifiedHead| last.log >= log)
        {
            return Err(invalid(at));
        }
        heads.push(VerifiedHead { log, size, root });
    }
    if heads.is_empty() {
        return Err(invalid(r.pos()));
    }
    Ok(heads)
}

impl EnrollmentPins {
    /// Constructs an independently pinned state at genesis policy epoch zero.
    pub fn pinned(pin: PinFile, heads: Vec<VerifiedHead>) -> Result<Self, RecordError> {
        Self::new(PinAssurance::Pinned, pin, heads)
    }

    /// Constructs an explicit unconfirmed first-contact view at epoch zero.
    ///
    /// The caller must label this state `FirstContactUnconfirmed`. It is useful
    /// for display and comparison only; no write may be authorized from it.
    pub fn first_contact_unconfirmed(
        pin: PinFile,
        heads: Vec<VerifiedHead>,
    ) -> Result<Self, RecordError> {
        Self::new(PinAssurance::FirstContactUnconfirmed, pin, heads)
    }

    fn new(
        assurance: PinAssurance,
        pin: PinFile,
        heads: Vec<VerifiedHead>,
    ) -> Result<Self, RecordError> {
        if !valid_heads(&heads) {
            return Err(invalid(0));
        }
        let state = Self {
            assurance,
            policy_epoch: 0,
            policy_digest: pin.policy,
            write_floor: pin.write_floor,
            pin,
            heads,
        };
        state.encode()?;
        Ok(state)
    }

    /// Current assurance level.
    pub const fn assurance(&self) -> PinAssurance {
        self.assurance
    }

    /// Complete independently pinned static tuple.
    pub const fn pin(&self) -> &PinFile {
        &self.pin
    }

    /// Current policy epoch.
    pub const fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    /// Digest of the exact current policy.
    pub const fn policy_digest(&self) -> [u8; 48] {
        self.policy_digest
    }

    /// Current monotone write floor.
    pub const fn write_floor(&self) -> u64 {
        self.write_floor
    }

    /// Complete verified-head set.
    pub fn heads(&self) -> &[VerifiedHead] {
        &self.heads
    }

    /// Encodes the complete state as one canonical record.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        if !valid_heads(&self.heads) || self.write_floor < self.pin.write_floor {
            return Err(invalid(0));
        }
        let pin_bytes = self.pin.encode()?;
        let mut out = Vec::with_capacity(
            TAG.len()
                .saturating_add(pin_bytes.len())
                .saturating_add(128),
        );
        out.extend_from_slice(TAG);
        put_u64(&mut out, self.assurance.wire());
        put_b(&mut out, &pin_bytes)?;
        put_u64(&mut out, self.policy_epoch);
        put_b(&mut out, &self.policy_digest)?;
        put_u64(&mut out, self.write_floor);
        encode_heads(&mut out, &self.heads)?;
        check_record_size(&out)?;
        // Public fields of `PinFile` make syntactically valid but non-canonical
        // states constructible only inside this crate's tests. Validate by
        // decoding the exact bytes before exposing them as a record.
        let _ = Self::decode(&out)?;
        Ok(out)
    }

    /// Strictly decodes one complete canonical state record.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        if !input.starts_with(TAG) {
            return Err(RecordError::new(RecordErrorKind::UnknownRecord, 0));
        }
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let assurance_at = r.pos();
        let assurance = PinAssurance::from_wire(r.u64()?, assurance_at)?;
        let pin_span = r.b()?;
        let pin = PinFile::decode(pin_span.bytes).map_err(|error| {
            RecordError::new(error.kind, pin_span.start.saturating_add(error.offset))
        })?;
        let policy_epoch = r.u64()?;
        let policy_digest = r.k()?;
        let floor_at = r.pos();
        let write_floor = r.u64()?;
        if write_floor < pin.write_floor {
            return Err(monotonic(floor_at));
        }
        if policy_epoch == 0 && policy_digest != pin.policy {
            return Err(scope(r.pos()));
        }
        if policy_epoch != 0 && policy_digest == pin.policy {
            return Err(invalid(r.pos()));
        }
        let heads = decode_heads(&mut r)?;
        r.finish()?;
        Ok(Self {
            assurance,
            pin,
            policy_epoch,
            policy_digest,
            write_floor,
            heads,
        })
    }

    /// Confirms an explicit first-contact view against a complete independent pin.
    ///
    /// The comparison is byte-for-byte over the decoded static tuple. A mismatch
    /// returns an error and leaves `self` unchanged; it is never treated as a
    /// fresh TOFU event. Reconfirming the same pinned tuple is idempotent.
    pub fn confirm(&self, independent: &PinFile) -> Result<Self, EnrollmentPinError> {
        if self.pin != *independent {
            return Err(EnrollmentPinError::PinMismatch {
                field: "externalPin",
            });
        }
        let mut next = self.clone();
        next.assurance = PinAssurance::Pinned;
        Ok(next)
    }

    /// Validates that `candidate` may atomically succeed this state.
    ///
    /// The static pin and assurance are exact. Policy epoch and write floor are
    /// monotone; an epoch advance must name a different policy digest because
    /// the epoch itself is inside the signed policy. Every prior verified head
    /// must remain present, its size may only increase, and its root may not
    /// change at the same size. All validation completes before the caller is
    /// given a successor value.
    pub fn check_successor(&self, candidate: &Self) -> Result<(), EnrollmentPinError> {
        if candidate.pin != self.pin {
            return Err(EnrollmentPinError::PinMismatch {
                field: "externalPin",
            });
        }
        if candidate.assurance != self.assurance {
            return Err(EnrollmentPinError::PinMismatch { field: "assurance" });
        }
        if candidate.write_floor < self.write_floor {
            return Err(EnrollmentPinError::Rollback {
                field: "writeFloor",
            });
        }
        if candidate.policy_epoch < self.policy_epoch {
            return Err(EnrollmentPinError::Rollback {
                field: "policyEpoch",
            });
        }
        if candidate.policy_epoch == self.policy_epoch
            && candidate.policy_digest != self.policy_digest
        {
            return Err(EnrollmentPinError::PinMismatch {
                field: "policyDigest",
            });
        }
        if candidate.policy_epoch != self.policy_epoch
            && candidate.policy_digest == self.policy_digest
        {
            return Err(EnrollmentPinError::PinMismatch {
                field: "policyDigest",
            });
        }
        for prior in &self.heads {
            let Some(next) = candidate.heads.iter().find(|head| head.log == prior.log) else {
                return Err(EnrollmentPinError::Rollback {
                    field: "verifiedHead",
                });
            };
            if next.size < prior.size {
                return Err(EnrollmentPinError::Rollback {
                    field: "verifiedHead.size",
                });
            }
            if next.size == prior.size && next.root != prior.root {
                return Err(EnrollmentPinError::PinMismatch {
                    field: "verifiedHead.root",
                });
            }
        }
        Ok(())
    }

    /// Constructs a complete atomic successor after independent verification.
    ///
    /// `advance` is a whole tuple, not a collection of mutable fields. The
    /// caller must already have verified the policy succession, root/log
    /// consistency proofs and floor evidence; this object enforces their
    /// non-rollback and continuity shape before replacing the local pin state.
    pub fn advance(&self, advance: PinAdvance) -> Result<Self, EnrollmentPinError> {
        if !valid_heads(&advance.heads) {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, 0).into());
        }
        let candidate = Self {
            assurance: self.assurance,
            pin: self.pin.clone(),
            policy_epoch: advance.policy_epoch,
            policy_digest: advance.policy_digest,
            write_floor: advance.write_floor,
            heads: advance.heads,
        };
        self.check_successor(&candidate)?;
        candidate.encode()?;
        Ok(candidate)
    }

    /// Whether this state may authorize any remote write.
    pub fn write_allowed(&self) -> Result<(), EnrollmentPinError> {
        match self.assurance {
            PinAssurance::Pinned => Ok(()),
            PinAssurance::FirstContactUnconfirmed => {
                Err(EnrollmentPinError::UnconfirmedFirstContact)
            }
        }
    }
}

/// Storage precondition for publishing a pin.
///
/// `InitialInstall` is permitted only for a genuinely new remote binding. An
/// established binding must supply its complete current bytes and metadata; a
/// missing pin is a fail-closed state, never a fresh first contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinPublicationState<'a> {
    /// No binding has been established yet.
    InitialInstall,
    /// An established remote binding.
    Established {
        /// Complete current record bytes and compare metadata sampled before reading them.
        current: Option<(&'a [u8], StorageObjectMetadata)>,
    },
}

/// Publishes one complete pin record with storage compare-and-publish atomicity.
///
/// For [`PinPublicationState::Established`], the bytes must have been read after
/// their metadata was sampled, as required by [`StorageFs`]. Missing current
/// bytes are [`EnrollmentPinError::MissingPin`], never first contact. The candidate is
/// fully decoded and successor-checked before storage is called. Publication
/// then uses either `NoReplace` or `ReplaceExpected` with both generation and
/// fence. The caller must synchronize the parent directory before treating the
/// receipt as durable; a crash may reopen either the old or the new complete
/// generation, but never a mixed tuple.
pub fn publish_pins<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    state: PinPublicationState<'_>,
    candidate: &EnrollmentPins,
) -> Result<PublishReceipt, EnrollmentPinError> {
    let bytes = candidate.encode()?;
    let mode = match state {
        PinPublicationState::Established {
            current: Some((bytes, metadata)),
        } => {
            let prior = EnrollmentPins::decode(bytes)?;
            prior.check_successor(candidate)?;
            PublishMode::ReplaceExpected {
                generation: metadata.generation,
                fence: metadata.fence,
            }
        }
        PinPublicationState::Established { current: None } => {
            return Err(EnrollmentPinError::MissingPin);
        }
        PinPublicationState::InitialInstall => PublishMode::NoReplace,
    };
    storage.publish(path, &bytes, mode).map_err(Into::into)
}

/// Exact scope of a first-land PoP challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstLandScope {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository/target log.
    pub repo_log: [u8; 16],
    /// Account owning the lineage.
    pub account: [u8; 16],
    /// Immutable device lineage.
    pub lineage: [u8; 16],
    /// Policy epoch pinned for this attempt.
    pub policy_epoch: u64,
    /// One-use challenge nonce supplied by the server.
    pub nonce: [u8; 16],
    /// Acceptance interval upper bound in milliseconds.
    pub acceptance_upper_ms: u64,
}

/// Canonical PoP signing input for a first-land enrollment proof.
pub fn enrollment_pop_input(
    scope: &FirstLandScope,
    typed_pk: &[u8],
) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::with_capacity(
        POP_CONTEXT
            .len()
            .saturating_add(180)
            .saturating_add(typed_pk.len()),
    );
    out.extend_from_slice(POP_CONTEXT);
    put_b(&mut out, &scope.domain)?;
    put_b(&mut out, &scope.repo_log)?;
    put_b(&mut out, &scope.account)?;
    put_b(&mut out, &scope.lineage)?;
    put_u64(&mut out, scope.policy_epoch);
    put_b(&mut out, &scope.nonce)?;
    put_u64(&mut out, scope.acceptance_upper_ms);
    put_b(&mut out, typed_pk)?;
    Ok(out)
}

/// Replayed enrollment facts needed by the first-land gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnrollmentKeyFacts {
    /// Account owning the lineage.
    pub account: [u8; 16],
    /// Immutable device lineage.
    pub lineage: [u8; 16],
    /// Current typed Key_ID.
    pub key: [u8; 48],
    /// Exact lifecycle status at the pre-state.
    pub status: LineageStatus,
    /// Signed purpose bits.
    pub purposes: u64,
    /// Exclusive expiry in milliseconds.
    pub not_after_ms: u64,
}

/// Exact replayed-roster lookup boundary used before object or land access.
pub trait EnrollmentRoster {
    /// Returns facts for one typed Key_ID at the exact selected pre-state.
    fn enrollment_facts(&self, key: &[u8; 48]) -> Option<EnrollmentKeyFacts>;
}

impl EnrollmentRoster for Prestate {
    fn enrollment_facts(&self, key: &[u8; 48]) -> Option<EnrollmentKeyFacts> {
        let lineage = self.replayed_lineage_by_key(key)?;
        Some(EnrollmentKeyFacts {
            account: lineage.account,
            lineage: lineage.lineage,
            key: lineage.key,
            status: lineage.status,
            purposes: lineage.purposes,
            not_after_ms: lineage.not_after_ms,
        })
    }
}

/// Refusal from a cryptographic PoP implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopRefusal;

/// Cryptographic verification boundary for the first-land PoP.
pub trait PopVerifier {
    /// Verifies `signature` over the exact canonical signing input.
    fn verify_pop(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), PopRefusal>;
}

/// One first-land enrollment proof. `lookup_typed_pk` is public lookup material
/// extracted from `.ord/signers/`; it is never authority by itself.
#[derive(Debug, Clone, Copy)]
pub struct FirstLandProof<'a> {
    /// Exact scope and challenge.
    pub scope: FirstLandScope,
    /// Canonical typed public key (`B(algorithm)||B(publicBytes)`).
    pub lookup_typed_pk: &'a [u8],
    /// PoP signature over [`enrollment_pop_input`].
    pub pop_signature: &'a [u8],
}

fn decode_lookup_typed_pk(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), RecordError> {
    let mut r = Reader::new(bytes);
    let algorithm = r.b()?.bytes.to_vec();
    let public = r.b()?.bytes.to_vec();
    r.finish()?;
    if algorithm.is_empty() || public.is_empty() {
        return Err(invalid(0));
    }
    Ok((algorithm, public))
}

/// Evaluates the enrollment and PoP gate required before a first land.
///
/// The gate deliberately does not create or stage enrollment. It resolves the
/// public lookup key in the exact replayed pre-state, refuses pending or other
/// inactive keys, compares account/lineage/domain/epoch scope, checks the land
/// purpose and acceptance expiry, and only then verifies PoP. Returning `Ok`
/// means enrollment was already independently committed; this function itself
/// never confers enrollment or policy membership.
pub fn evaluate_first_land<R: EnrollmentRoster + ?Sized, V: PopVerifier + ?Sized>(
    pins: &EnrollmentPins,
    roster: &R,
    proof: &FirstLandProof<'_>,
    verifier: &V,
) -> Result<EnrollmentKeyFacts, EnrollmentPinError> {
    pins.write_allowed()?;
    if pins.pin.domain != proof.scope.domain {
        return Err(EnrollmentPinError::PinMismatch { field: "domain" });
    }
    if !pins
        .heads
        .iter()
        .any(|head| head.log == proof.scope.repo_log)
    {
        return Err(EnrollmentPinError::KeyScopeMismatch { field: "repoLog" });
    }
    if pins.policy_epoch != proof.scope.policy_epoch {
        return Err(EnrollmentPinError::PinMismatch {
            field: "policyEpoch",
        });
    }
    let (algorithm, public) = decode_lookup_typed_pk(proof.lookup_typed_pk)?;
    let (key, _) = typed_key_ids(&algorithm, &public)
        .map_err(|_| RecordError::new(RecordErrorKind::InvalidValue, 0))?;
    let Some(facts) = roster.enrollment_facts(&key) else {
        return Err(EnrollmentPinError::KeyNotEnrolled { key });
    };
    if facts.key != key {
        return Err(EnrollmentPinError::KeyScopeMismatch { field: "key" });
    }
    if facts.status == LineageStatus::Pending {
        return Err(EnrollmentPinError::PendingKey { key });
    }
    if facts.status != LineageStatus::Active {
        return Err(EnrollmentPinError::InactiveKey { key });
    }
    if facts.account != proof.scope.account {
        return Err(EnrollmentPinError::KeyScopeMismatch { field: "account" });
    }
    if facts.lineage != proof.scope.lineage {
        return Err(EnrollmentPinError::KeyScopeMismatch { field: "lineage" });
    }
    if facts.purposes & PURPOSE_LAND != PURPOSE_LAND
        || proof.scope.acceptance_upper_ms >= facts.not_after_ms
    {
        return Err(EnrollmentPinError::LandingNotAuthorized { key });
    }
    let input = enrollment_pop_input(&proof.scope, proof.lookup_typed_pk)?;
    verifier
        .verify_pop(&algorithm, &public, &input, proof.pop_signature)
        .map_err(|_| EnrollmentPinError::PopInvalid { key })?;
    Ok(facts)
}
