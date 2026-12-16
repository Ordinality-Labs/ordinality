//! Uniform public delivery predicate (M4 task 4.37).
//!
//! The predicate is the single projection point used by status, idempotent
//! dedup, proof and head reads. It consumes a caller-verified finality cursor
//! and one attempt whose stored promise and HWM have already been established
//! by the task-3.7 idempotent-status lane. It does not authenticate a caller,
//! verify witness cryptography, mint a receipt, or replace the stored promise.
//!
//! Native-A visibility requires only the durable stored promise and its
//! verified HWM, so a retry returns those bytes verbatim. Native-B additionally
//! requires witnessed publication finality covering that HWM. There is no
//! cached visibility bit: after a crash the same predicate input is evaluated
//! again, and a native-B attempt whose finality evidence is absent or behind
//! yields a held DTO with no promise bytes. A same-cut root conflict is
//! contradictory durable evidence and fails closed rather than becoming a
//! pending status.

use std::error::Error;
use std::fmt;

use crate::group_boundary::{StorageRole, Tuple, MIN_FRAME_BYTES};
use crate::id::Digest48;
use crate::idempotent_status::StoredStatusOutcome;
use crate::publication_pair::PublicationHead;
use crate::publication_roles::PUBLICATION_DIGEST_BYTES;
use crate::rec_codec::TypedId;
use crate::request_index::{RequestScope, RequestToken};

/// The read lane projecting an attempt.
///
/// All variants intentionally use the same predicate and DTO. The variant is
/// part of the input so callers cannot accidentally maintain parallel read
/// implementations, but it never selects different visibility rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeliveryReadKind {
    /// Authenticated operation-status read.
    Status,
    /// Idempotent lookup/deduplication read.
    Dedup,
    /// Publication-proof read.
    Proof,
    /// Public or authenticated head read.
    Head,
}

/// Public visibility selected by the predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeliveryVisibility {
    /// The first request intent exists but no durable stored outcome exists.
    PendingCompletion,
    /// A stored outcome exists, but native-B finality does not cover its HWM.
    HeldForFinality,
    /// The exact stored promise may be exposed.
    Final,
}

impl DeliveryVisibility {
    /// Whether the DTO carries the exact stored promise bytes.
    pub const fn carries_promise(self) -> bool {
        matches!(self, Self::Final)
    }
}

/// Stable deduplicating identity of one client attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeliveryAttemptKey {
    scope: RequestScope,
    token: RequestToken,
    payload_digest: Digest48,
}

impl DeliveryAttemptKey {
    /// Constructs an attempt key already selected by the authenticated request
    /// and idempotency lanes.
    pub const fn new(scope: RequestScope, token: RequestToken, payload_digest: Digest48) -> Self {
        Self {
            scope,
            token,
            payload_digest,
        }
    }

    /// Stable token scope.
    pub const fn scope(&self) -> RequestScope {
        self.scope
    }

    /// Stable idempotency token.
    pub const fn token(&self) -> RequestToken {
        self.token
    }

    /// Digest of the canonical unsigned request payload.
    pub const fn payload_digest(&self) -> Digest48 {
        self.payload_digest
    }
}

/// Exact promise bytes pinned by the verified installed HWM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDeliveryPromise {
    hwm: Tuple,
    bytes: Vec<u8>,
}

impl StoredDeliveryPromise {
    /// Constructs a nonempty exact stored promise at its verified HWM.
    pub fn new(hwm: Tuple, bytes: Vec<u8>) -> Result<Self, DeliveryPredicateError> {
        if bytes.is_empty() {
            return Err(DeliveryPredicateError::InvalidAttempt("promiseBytes"));
        }
        Ok(Self { hwm, bytes })
    }

    /// Verified high-water mark authorizing this promise.
    pub const fn hwm(&self) -> &Tuple {
        &self.hwm
    }

    /// Exact bytes stored by the first completed attempt.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Completion state of an attempt known to the delivery lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryCompletion {
    /// No durable stored outcome has completed for the first intent.
    Pending,
    /// The first outcome is durable and immutable.
    Stored(StoredDeliveryPromise),
}

/// One authenticated request attempt presented to the uniform predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryAttempt {
    key: DeliveryAttemptKey,
    completion: DeliveryCompletion,
}

impl DeliveryAttempt {
    /// Constructs an attempt whose first intent has no durable outcome yet.
    pub const fn pending(key: DeliveryAttemptKey) -> Self {
        Self {
            key,
            completion: DeliveryCompletion::Pending,
        }
    }

    /// Constructs an attempt with its exact first stored promise and verified HWM.
    pub fn stored(
        key: DeliveryAttemptKey,
        hwm: Tuple,
        promise_bytes: Vec<u8>,
    ) -> Result<Self, DeliveryPredicateError> {
        Ok(Self {
            key,
            completion: DeliveryCompletion::Stored(StoredDeliveryPromise::new(hwm, promise_bytes)?),
        })
    }

    /// Stable deduplicating attempt identity.
    pub const fn key(&self) -> DeliveryAttemptKey {
        self.key
    }

    /// Completion state available to the public predicate.
    pub const fn completion(&self) -> &DeliveryCompletion {
        &self.completion
    }
}

impl From<&StoredStatusOutcome> for DeliveryAttempt {
    /// Consumes the verified task-3.7 outcome as opaque bytes. The conversion
    /// copies exactly once and performs no reserialization, signing or
    /// candidate substitution.
    fn from(stored: &StoredStatusOutcome) -> Self {
        let key = DeliveryAttemptKey::new(stored.scope(), stored.token(), stored.payload_digest());
        let promise = StoredDeliveryPromise {
            hwm: stored.group().descriptor().new.clone(),
            bytes: stored.response_bytes().to_vec(),
        };
        Self {
            key,
            completion: DeliveryCompletion::Stored(promise),
        }
    }
}

/// Caller-verified witnessed publication finality.
///
/// The witness-quorum and publication-proof lanes must already have verified
/// the signed note, roster quorum, strict evidence required by policy, chain
/// consistency, and publication-head bindings. This compact cursor is only the
/// durability/visibility fact extracted from that verification: the witnessed
/// publication head, the exact note digest, and the journal cut covered by the
/// dependent checkpoint. This module deliberately does not re-verify signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFinalityCursor {
    /// Authority domain in the request scope width.
    pub domain: [u8; 16],
    /// Repository log whose authority-journal cut is covered.
    pub repo_log: [u8; 16],
    /// Witnessed publication tree size.
    pub publication_size: u64,
    /// Witnessed RFC 9162 publication root at `publication_size`.
    pub publication_root: [u8; PUBLICATION_DIGEST_BYTES],
    /// SHA-256 digest of the exact witnessed unsigned note text.
    pub note_digest: [u8; PUBLICATION_DIGEST_BYTES],
    /// Authority journal tree size covered by the dependent checkpoint.
    pub cut_size: u64,
    /// Authority journal root at `cut_size`.
    pub cut_root: TypedId,
}

impl VerifiedFinalityCursor {
    /// Extracts the finality facts from a witnessed publication head. `domain`
    /// must be the pinned authority domain under which the head and note were
    /// verified; it is carried here so a cursor cannot be replayed across a
    /// same-shaped authority domain.
    pub fn from_publication_head(
        domain: [u8; 16],
        repo_log: [u8; 16],
        head: &PublicationHead,
        note_digest: [u8; PUBLICATION_DIGEST_BYTES],
    ) -> Result<Self, DeliveryPredicateError> {
        let publication_root: [u8; PUBLICATION_DIGEST_BYTES] = head
            .tree_root
            .as_slice()
            .try_into()
            .map_err(|_| DeliveryPredicateError::InvalidCursor("publicationRoot"))?;
        Ok(Self {
            domain,
            repo_log,
            publication_size: head.tree_size,
            publication_root,
            note_digest,
            cut_size: head.cut_size,
            cut_root: head.cut_root.clone(),
        })
    }
}

/// Input to one uniform delivery projection.
#[derive(Debug, Clone, Copy)]
pub struct DeliveryInput<'a> {
    /// Native storage role whose visibility rule applies.
    pub role: StorageRole,
    /// Read lane requesting the projection. Every lane uses the same result.
    pub read: DeliveryReadKind,
    /// Authenticated attempt selected by the request/idempotency lanes.
    pub attempt: &'a DeliveryAttempt,
    /// Witnessed finality, when it is currently available and durable.
    pub finality: Option<&'a VerifiedFinalityCursor>,
}

/// One public DTO returned identically by status, dedup, proof and head reads.
///
/// `promise` is present only when `visibility` is
/// [`DeliveryVisibility::Final`]. In every held or pending state it is absent;
/// in particular native-B never exposes tentative stored bytes before covering
/// finality. This is a typed DTO, not a media-type serialization. JSON/CBOR or
/// other public encodings belong to the endpoint adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicDeliveryDto {
    visibility: DeliveryVisibility,
    attempt: DeliveryAttemptKey,
    hwm: Option<Tuple>,
    finality: Option<VerifiedFinalityCursor>,
    promise: Option<Vec<u8>>,
}

impl PublicDeliveryDto {
    /// Visibility selected by the uniform predicate.
    pub const fn visibility(&self) -> DeliveryVisibility {
        self.visibility
    }

    /// Stable attempt identity.
    pub const fn attempt(&self) -> DeliveryAttemptKey {
        self.attempt
    }

    /// Verified HWM of the stored promise, when completion is durable.
    pub fn hwm(&self) -> Option<&Tuple> {
        self.hwm.as_ref()
    }

    /// Verified finality cursor supplied to this projection, when available.
    pub fn finality(&self) -> Option<&VerifiedFinalityCursor> {
        self.finality.as_ref()
    }

    /// Exact first stored promise bytes when visible.
    pub fn promise_bytes(&self) -> Option<&[u8]> {
        self.promise.as_deref()
    }

    /// Whether this DTO carries no promise bytes.
    pub fn conceals_promise(&self) -> bool {
        self.promise.is_none()
    }
}

/// Exact delivery-predicate refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryPredicateError {
    /// The attempt facts are malformed before projection.
    InvalidAttempt(&'static str),
    /// The compact finality cursor is malformed before projection.
    InvalidCursor(&'static str),
    /// A finality cursor verified for one authority domain or repository log was offered for another.
    CursorScopeMismatch(&'static str),
    /// The HWM root and finality cut root use incompatible digest widths.
    HwmAlgorithmMismatch,
    /// Finality evidence contradicts durable HWM evidence at the same cut.
    FinalityConflict(&'static str),
}

impl DeliveryPredicateError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidAttempt(_) => "ERR_DELIVERY_ATTEMPT_INVALID",
            Self::InvalidCursor(_) => "ERR_DELIVERY_FINALITY_INVALID",
            Self::CursorScopeMismatch(_) => "ERR_DELIVERY_FINALITY_SCOPE",
            Self::HwmAlgorithmMismatch => "ERR_DELIVERY_FINALITY_ALGORITHM",
            Self::FinalityConflict(_) => "ERR_DELIVERY_FINALITY_CONFLICT",
        }
    }
}

impl fmt::Display for DeliveryPredicateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAttempt(field) => write!(f, "{}:{field}", self.code()),
            Self::InvalidCursor(field) => write!(f, "{}:{field}", self.code()),
            Self::CursorScopeMismatch(field) => write!(f, "{}:{field}", self.code()),
            Self::HwmAlgorithmMismatch => f.write_str(self.code()),
            Self::FinalityConflict(field) => write!(f, "{}:{field}", self.code()),
        }
    }
}
impl Error for DeliveryPredicateError {}

fn valid_hwm(tuple: &Tuple, role: StorageRole) -> bool {
    if tuple.root.len() != 48 && tuple.root.len() != 64 {
        return false;
    }
    let Some(frame_bytes) = tuple.count.checked_mul(MIN_FRAME_BYTES) else {
        return false;
    };
    let Some(minimum_end) = role.header_len().checked_add(frame_bytes) else {
        return false;
    };
    if tuple.count == 0 {
        tuple.end == role.header_len() && tuple.root.iter().all(|byte| *byte == 0)
    } else {
        tuple.end >= minimum_end && tuple.root.iter().any(|byte| *byte != 0)
    }
}

fn validate_cursor(cursor: &VerifiedFinalityCursor) -> Result<(), DeliveryPredicateError> {
    if cursor.publication_size == 0 || cursor.publication_size.checked_rem(2) != Some(0) {
        return Err(DeliveryPredicateError::InvalidCursor("publicationSize"));
    }
    if cursor.cut_root.digest.len() != cursor.cut_root.alg.width() {
        return Err(DeliveryPredicateError::InvalidCursor("cutRoot"));
    }
    Ok(())
}

fn cursor_covers(
    cursor: &VerifiedFinalityCursor,
    hwm: &Tuple,
) -> Result<bool, DeliveryPredicateError> {
    if cursor.cut_root.digest.len() != hwm.root.len() {
        return Err(DeliveryPredicateError::HwmAlgorithmMismatch);
    }
    if cursor.cut_size == hwm.count {
        if cursor.cut_root.digest == hwm.root {
            Ok(true)
        } else {
            Err(DeliveryPredicateError::FinalityConflict("cutRoot"))
        }
    } else {
        Ok(cursor.cut_size > hwm.count)
    }
}

/// The single stateless public delivery predicate.
///
/// The type has no cache or mutable visibility state by design. A restarted
/// process evaluates exactly the same durable inputs and cannot confuse a
/// pre-crash tentative projection with durable finality.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryPredicate;

impl DeliveryPredicate {
    /// Projects one attempt through the single A/B delivery predicate.
    pub fn project(input: DeliveryInput<'_>) -> Result<PublicDeliveryDto, DeliveryPredicateError> {
        let _uniform_read_lane = input.read;
        if let Some(cursor) = input.finality {
            validate_cursor(cursor)?;
            if cursor.domain != *input.attempt.key().scope().domain() {
                return Err(DeliveryPredicateError::CursorScopeMismatch("domain"));
            }
            if cursor.repo_log != *input.attempt.key().scope().repo_log() {
                return Err(DeliveryPredicateError::CursorScopeMismatch("repoLog"));
            }
        }

        let (completion_hwm, stored_promise) = match input.attempt.completion() {
            DeliveryCompletion::Pending => (None, None),
            DeliveryCompletion::Stored(promise) => {
                if promise.bytes().is_empty() {
                    return Err(DeliveryPredicateError::InvalidAttempt("promiseBytes"));
                }
                if !valid_hwm(promise.hwm(), input.role) {
                    return Err(DeliveryPredicateError::InvalidAttempt("hwm"));
                }
                (Some(promise.hwm().clone()), Some(promise.bytes().to_vec()))
            }
        };

        // Contradictory finality is evaluated even for native-A when a cursor
        // is supplied. A never waits for finality, but verified durable evidence
        // that conflicts at the same cut is a halt, not an ignorable fact.
        let finality_coverage = match (input.finality, hwm_for_check(input.attempt)) {
            (Some(cursor), Some(promise_hwm)) => Some(cursor_covers(cursor, promise_hwm)?),
            _ => None,
        };
        let visible = match (input.role, input.attempt.completion()) {
            (StorageRole::A, DeliveryCompletion::Stored(_)) => true,
            (StorageRole::B, DeliveryCompletion::Stored(_)) => finality_coverage == Some(true),
            (_, DeliveryCompletion::Pending) => false,
        };

        let visibility = match (input.attempt.completion(), visible) {
            (DeliveryCompletion::Pending, _) => DeliveryVisibility::PendingCompletion,
            (DeliveryCompletion::Stored(_), true) => DeliveryVisibility::Final,
            (DeliveryCompletion::Stored(_), false) => DeliveryVisibility::HeldForFinality,
        };

        Ok(PublicDeliveryDto {
            visibility,
            attempt: input.attempt.key(),
            hwm: completion_hwm,
            finality: input.finality.cloned(),
            promise: if visible { stored_promise } else { None },
        })
    }
}

fn hwm_for_check(attempt: &DeliveryAttempt) -> Option<&Tuple> {
    match attempt.completion() {
        DeliveryCompletion::Pending => None,
        DeliveryCompletion::Stored(promise) => Some(promise.hwm()),
    }
}

/// Free-function form of [`DeliveryPredicate::project`] for adapters that do
/// not need to name the zero-sized predicate value.
pub fn project_delivery(
    input: DeliveryInput<'_>,
) -> Result<PublicDeliveryDto, DeliveryPredicateError> {
    DeliveryPredicate::project(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rec_codec::HashAlg;

    fn scope(fill: u8) -> RequestScope {
        RequestScope::new(
            [fill; 16],
            [fill.wrapping_add(1); 16],
            [fill.wrapping_add(2); 16],
        )
    }

    fn key(fill: u8) -> DeliveryAttemptKey {
        DeliveryAttemptKey::new(
            scope(fill),
            RequestToken::from_u64(77),
            Digest48::from_array([fill.wrapping_add(3); 48]),
        )
    }

    fn hwm_for(role: StorageRole, count: u64, fill: u8) -> Tuple {
        Tuple {
            count,
            end: role
                .header_len()
                .checked_add(count.saturating_mul(MIN_FRAME_BYTES))
                .expect("small test hwm"),
            root: vec![fill; 48],
        }
    }

    fn hwm(count: u64, fill: u8) -> Tuple {
        hwm_for(StorageRole::A, count, fill)
    }

    fn cursor(cut_size: u64, cut_fill: u8) -> VerifiedFinalityCursor {
        VerifiedFinalityCursor {
            domain: [9; 16],
            repo_log: [10; 16],
            publication_size: 2,
            publication_root: [5; PUBLICATION_DIGEST_BYTES],
            note_digest: [6; PUBLICATION_DIGEST_BYTES],
            cut_size,
            cut_root: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![cut_fill; 48],
            },
        }
    }

    fn stored_attempt_for(role: StorageRole, fill: u8) -> DeliveryAttempt {
        DeliveryAttempt::stored(
            key(9),
            hwm_for(role, 2, fill),
            b"exact stored promise bytes".to_vec(),
        )
        .expect("valid stored attempt")
    }

    fn stored_attempt(fill: u8) -> DeliveryAttempt {
        stored_attempt_for(StorageRole::A, fill)
    }

    fn input<'a>(
        role: StorageRole,
        read: DeliveryReadKind,
        attempt: &'a DeliveryAttempt,
        finality: Option<&'a VerifiedFinalityCursor>,
    ) -> DeliveryInput<'a> {
        DeliveryInput {
            role,
            read,
            attempt,
            finality,
        }
    }

    // Feature: m4-server-core, Property AT-08: one A DTO across all read lanes
    #[test]
    fn positive_native_a_returns_identical_stored_promise_for_every_read_kind() {
        let attempt = stored_attempt(7);
        let mut baseline = None;
        for read in [
            DeliveryReadKind::Status,
            DeliveryReadKind::Dedup,
            DeliveryReadKind::Proof,
            DeliveryReadKind::Head,
        ] {
            let dto = DeliveryPredicate::project(input(StorageRole::A, read, &attempt, None))
                .expect("native-A stored promise is visible");
            assert_eq!(dto.visibility(), DeliveryVisibility::Final);
            assert_eq!(
                dto.promise_bytes(),
                Some(b"exact stored promise bytes".as_slice())
            );
            assert_eq!(dto.hwm(), Some(&hwm(2, 7)));
            if let Some(previous) = &baseline {
                assert_eq!(&dto, previous, "read kind must not change the public DTO");
            } else {
                baseline = Some(dto);
            }
        }
    }

    // Feature: m4-server-core, Property AT-08/AT-C08: B holds unwitnessed bytes
    #[test]
    fn positive_native_b_holds_without_finality_then_exposes_same_promise_when_covered() {
        let attempt = stored_attempt_for(StorageRole::B, 8);
        let held = DeliveryPredicate::project(input(
            StorageRole::B,
            DeliveryReadKind::Status,
            &attempt,
            None,
        ))
        .expect("missing finality is a hold, not an error");
        assert_eq!(held.visibility(), DeliveryVisibility::HeldForFinality);
        assert!(held.conceals_promise());
        assert_eq!(held.promise_bytes(), None);

        let covering = cursor(2, 8);
        let visible = DeliveryPredicate::project(input(
            StorageRole::B,
            DeliveryReadKind::Proof,
            &attempt,
            Some(&covering),
        ))
        .expect("covering finality releases B promise");
        assert_eq!(visible.visibility(), DeliveryVisibility::Final);
        assert_eq!(
            visible.promise_bytes(),
            Some(b"exact stored promise bytes".as_slice())
        );
        assert_eq!(visible.finality(), Some(&covering));
    }

    // Feature: m4-server-core, Property AT-08: all B read kinds share one DTO
    #[test]
    fn positive_native_b_covered_projection_is_identical_across_all_reads() {
        let attempt = stored_attempt_for(StorageRole::B, 11);
        let covering = cursor(4, 33);
        let mut baseline = None;
        for read in [
            DeliveryReadKind::Status,
            DeliveryReadKind::Dedup,
            DeliveryReadKind::Proof,
            DeliveryReadKind::Head,
        ] {
            let dto = project_delivery(input(StorageRole::B, read, &attempt, Some(&covering)))
                .expect("newer verified cut covers attempt");
            assert_eq!(dto.visibility(), DeliveryVisibility::Final);
            if let Some(previous) = &baseline {
                assert_eq!(&dto, previous);
            } else {
                baseline = Some(dto);
            }
        }
    }

    // Feature: m4-server-core, Property AT-C08: pending completion exposes no bytes
    #[test]
    fn positive_pending_attempt_is_pending_for_both_roles_and_every_read() {
        let attempt = DeliveryAttempt::pending(key(9));
        for role in [StorageRole::A, StorageRole::B] {
            for read in [
                DeliveryReadKind::Status,
                DeliveryReadKind::Dedup,
                DeliveryReadKind::Proof,
                DeliveryReadKind::Head,
            ] {
                let dto = DeliveryPredicate::project(input(role, read, &attempt, None))
                    .expect("pending is a valid public projection");
                assert_eq!(dto.visibility(), DeliveryVisibility::PendingCompletion);
                assert!(dto.conceals_promise());
                assert_eq!(dto.hwm(), None);
            }
        }
    }

    // Feature: m4-server-core, Property AT-C08: behind finality is held, never final
    #[test]
    fn negative_native_b_behind_finality_holds_without_promise() {
        let attempt = stored_attempt_for(StorageRole::B, 12);
        let behind = cursor(1, 12);
        let dto = DeliveryPredicate::project(input(
            StorageRole::B,
            DeliveryReadKind::Head,
            &attempt,
            Some(&behind),
        ))
        .expect("behind finality is not contradictory");
        assert_eq!(dto.visibility(), DeliveryVisibility::HeldForFinality);
        assert!(dto.conceals_promise());
    }

    // Feature: m4-server-core, Property AT-C08: same-cut mutation fails closed
    #[test]
    fn negative_same_cut_root_conflict_is_error_even_when_a_does_not_need_finality() {
        let conflicting = cursor(2, 13);
        for role in [StorageRole::A, StorageRole::B] {
            let attempt = stored_attempt_for(role, 12);
            let error = DeliveryPredicate::project(input(
                role,
                DeliveryReadKind::Status,
                &attempt,
                Some(&conflicting),
            ))
            .expect_err("same-cut root mutation is contradictory evidence");
            assert_eq!(error, DeliveryPredicateError::FinalityConflict("cutRoot"));
            assert_eq!(error.code(), "ERR_DELIVERY_FINALITY_CONFLICT");
        }
    }

    // Feature: m4-server-core, Property AT-08: A visibility never waits for finality
    #[test]
    fn positive_native_a_returns_promise_even_when_verified_finality_is_behind() {
        let attempt = stored_attempt(7);
        let behind = cursor(1, 7);
        let dto = DeliveryPredicate::project(input(
            StorageRole::A,
            DeliveryReadKind::Head,
            &attempt,
            Some(&behind),
        ))
        .expect("behind finality is not a native-A visibility precondition");
        assert_eq!(dto.visibility(), DeliveryVisibility::Final);
        assert_eq!(
            dto.promise_bytes(),
            Some(b"exact stored promise bytes".as_slice())
        );
    }

    // Feature: m4-server-core, Property AT-C08: cross-domain cursor is refused
    #[test]
    fn negative_cross_domain_finality_cursor_is_scope_mismatch() {
        let attempt = stored_attempt_for(StorageRole::B, 7);
        let mut wrong = cursor(2, 7);
        wrong.domain = [8; 16];
        let error = DeliveryPredicate::project(input(
            StorageRole::B,
            DeliveryReadKind::Dedup,
            &attempt,
            Some(&wrong),
        ))
        .expect_err("cursor verified for another domain must not be consumed");
        assert_eq!(error, DeliveryPredicateError::CursorScopeMismatch("domain"));
    }

    // Feature: m4-server-core, Property AT-C08: cross-log cursor is refused with exact field
    #[test]
    fn negative_cross_log_finality_cursor_is_scope_mismatch() {
        let attempt = stored_attempt_for(StorageRole::B, 7);
        let mut wrong = cursor(2, 7);
        wrong.repo_log = [11; 16];
        let error = DeliveryPredicate::project(input(
            StorageRole::B,
            DeliveryReadKind::Status,
            &attempt,
            Some(&wrong),
        ))
        .expect_err("cursor verified for another repository log must not be consumed");
        assert_eq!(
            error,
            DeliveryPredicateError::CursorScopeMismatch("repoLog")
        );
    }

    // Feature: m4-server-core, Property AT-C08: malformed finality shape is exact
    #[test]
    fn negative_malformed_cursor_size_or_cut_digest_is_refused_before_projection() {
        let attempt = stored_attempt_for(StorageRole::B, 7);
        let mut odd = cursor(2, 7);
        odd.publication_size = 3;
        let error = DeliveryPredicate::project(input(
            StorageRole::B,
            DeliveryReadKind::Proof,
            &attempt,
            Some(&odd),
        ))
        .expect_err("odd publication tree size is malformed");
        assert_eq!(
            error,
            DeliveryPredicateError::InvalidCursor("publicationSize")
        );

        let mut bad_digest = cursor(2, 7);
        bad_digest.cut_root.digest.pop();
        let error = DeliveryPredicate::project(input(
            StorageRole::B,
            DeliveryReadKind::Proof,
            &attempt,
            Some(&bad_digest),
        ))
        .expect_err("wrong-width cut root is malformed");
        assert_eq!(error, DeliveryPredicateError::InvalidCursor("cutRoot"));
    }

    // Feature: m4-server-core, Property AT-C08: HWM shape and digest binding are exact
    #[test]
    fn negative_malformed_attempt_hwm_or_digest_width_is_refused() {
        let mut bad = stored_attempt(7);
        let DeliveryCompletion::Stored(promise) = bad.completion_mut_for_test() else {
            panic!("test attempt is stored")
        };
        promise.hwm_for_test().end = 1;

        let error =
            DeliveryPredicate::project(input(StorageRole::A, DeliveryReadKind::Status, &bad, None))
                .expect_err("role-invalid HWM cannot make a public promise");
        assert_eq!(error, DeliveryPredicateError::InvalidAttempt("hwm"));

        let attempt = stored_attempt_for(StorageRole::B, 7);
        let mut wrong_width = cursor(2, 7);
        wrong_width.cut_root.digest = vec![7; 64];
        wrong_width.cut_root.alg = HashAlg::Sha512;
        let error = DeliveryPredicate::project(input(
            StorageRole::B,
            DeliveryReadKind::Head,
            &attempt,
            Some(&wrong_width),
        ))
        .expect_err("different root widths cannot be compared as coverage");
        assert_eq!(error, DeliveryPredicateError::HwmAlgorithmMismatch);
    }

    // Feature: m4-server-core, Property AT-C08: empty candidate promise is not a promise
    #[test]
    fn negative_empty_promise_bytes_are_invalid_input() {
        let error = DeliveryAttempt::stored(key(9), hwm(2, 7), Vec::new())
            .expect_err("empty response cannot be a stored promise");
        assert_eq!(
            error,
            DeliveryPredicateError::InvalidAttempt("promiseBytes")
        );
    }

    // Feature: m4-server-core, Property AT-08: cursor extraction preserves exact head pins
    #[test]
    fn positive_cursor_from_publication_head_preserves_exact_finality_facts() {
        let head = PublicationHead {
            tree_size: 2,
            tree_root: vec![4; PUBLICATION_DIGEST_BYTES],
            frontier: vec![vec![4; PUBLICATION_DIGEST_BYTES]],
            anchor_position: 0,
            anchor_payload_id: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![1; 48],
            },
            dependent_position: 1,
            dependent_payload_id: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![2; 48],
            },
            identity_size: 10,
            identity_root: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![3; 48],
            },
            cut_size: 2,
            cut_root: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![7; 48],
            },
            heartbeat_serial: 5,
            checkpoint_ms: 6,
            covered_through_ms: 7,
        };
        let extracted =
            VerifiedFinalityCursor::from_publication_head([9; 16], [10; 16], &head, [8; 32])
                .expect("valid head extracts cursor");
        assert_eq!(extracted.domain, [9; 16]);
        assert_eq!(extracted.repo_log, [10; 16]);
        assert_eq!(extracted.publication_size, 2);
        assert_eq!(extracted.publication_root, [4; 32]);
        assert_eq!(extracted.note_digest, [8; 32]);
        assert_eq!(extracted.cut_size, 2);
        assert_eq!(extracted.cut_root.digest, vec![7; 48]);
    }

    impl DeliveryAttempt {
        fn completion_mut_for_test(&mut self) -> &mut DeliveryCompletion {
            &mut self.completion
        }
    }

    impl StoredDeliveryPromise {
        fn hwm_for_test(&mut self) -> &mut Tuple {
            &mut self.hwm
        }
    }
}
