use pqvcs_server_error::error::{BackendError, BackendErrorKind, DomainError, RefusalReason};
use pqvcs_server_foundation::config::AuthorityEra;
use pqvcs_server_foundation::id::{Digest48, LogId, RepoLogId, SignRequestId};

use std::collections::VecDeque;

use pqvcs_server_identity::sign::{
    CheckpointStatement, IdempotentLogSigner, IdempotentRootSigner, IdempotentSignJournal,
    LandReceipt, LogSigner, LogSignerBackend, Remaining, RootKeyType, RootSignOperation,
    RootSigner, RootSignerBackend, SignFailure, SignPurpose, VerifiedPackage, VerifiedPackageParts,
};

fn req(id: u8) -> SignRequestId {
    SignRequestId::from_array([id; SignRequestId::LEN])
}

fn digest(byte: u8) -> Digest48 {
    Digest48::from_array([byte; Digest48::LEN])
}

fn checkpoint(root_byte: u8, tree_size: u64) -> CheckpointStatement {
    CheckpointStatement::new(
        LogId::from_array([1u8; LogId::LEN]),
        tree_size,
        digest(root_byte),
        AuthorityEra::GENESIS,
        None,
    )
}

fn land_receipt(env_byte: u8, entry_index: u64) -> LandReceipt {
    LandReceipt::new(
        RepoLogId::from_array([2u8; RepoLogId::LEN]),
        LogId::from_array([1u8; LogId::LEN]),
        entry_index,
        digest(0xaa),
        digest(env_byte),
        AuthorityEra::GENESIS,
    )
}

fn package(
    request_id: SignRequestId,
    purpose: SignPurpose,
    digest48: Digest48,
    key_type: RootKeyType,
) -> VerifiedPackage {
    let one_time_index = match key_type {
        RootKeyType::Composite => None,
        RootKeyType::HssL1 => Some(7),
    };
    VerifiedPackage::new(VerifiedPackageParts {
        request_id,
        purpose,
        digest48,
        key_type,
        signature: vec![0x11; 32],
        verification_key: vec![0x22; 32],
        one_time_index,
        remaining: Remaining::Unlimited,
    })
    .expect("valid test package")
}

#[derive(Debug)]
struct MockRootBackend {
    key_type: RootKeyType,
    dispatches: usize,
    scripted: VecDeque<Result<VerifiedPackage, SignFailure>>,
}

impl MockRootBackend {
    fn new(key_type: RootKeyType) -> Self {
        Self {
            key_type,
            dispatches: 0,
            scripted: VecDeque::new(),
        }
    }

    fn push_outcome(&mut self, outcome: Result<VerifiedPackage, SignFailure>) {
        self.scripted.push_back(outcome);
    }
}

impl RootSignerBackend for MockRootBackend {
    fn key_type(&self) -> RootKeyType {
        self.key_type
    }

    fn remaining(&self) -> Remaining {
        Remaining::Unlimited
    }

    fn dispatch_sign(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.dispatches += 1;
        self.scripted
            .pop_front()
            .unwrap_or_else(|| Ok(package(request_id, purpose, digest48, self.key_type)))
    }
}

#[derive(Debug)]
struct MockLogBackend {
    key_type: RootKeyType,
    dispatches: usize,
    scripted: VecDeque<Result<VerifiedPackage, SignFailure>>,
}

impl MockLogBackend {
    fn new(key_type: RootKeyType) -> Self {
        Self {
            key_type,
            dispatches: 0,
            scripted: VecDeque::new(),
        }
    }

    fn push_outcome(&mut self, outcome: Result<VerifiedPackage, SignFailure>) {
        self.scripted.push_back(outcome);
    }
}

impl LogSignerBackend for MockLogBackend {
    fn dispatch_checkpoint(
        &mut self,
        request_id: SignRequestId,
        checkpoint: CheckpointStatement,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.dispatches += 1;
        self.scripted.pop_front().unwrap_or_else(|| {
            Ok(package(
                request_id,
                SignPurpose::Checkpoint,
                checkpoint.root_hash(),
                self.key_type,
            ))
        })
    }

    fn dispatch_land_receipt(
        &mut self,
        request_id: SignRequestId,
        receipt: LandReceipt,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.dispatches += 1;
        self.scripted.pop_front().unwrap_or_else(|| {
            Ok(package(
                request_id,
                SignPurpose::LandReceipt,
                receipt.envelope_hash(),
                self.key_type,
            ))
        })
    }

    fn remaining(&self) -> Remaining {
        Remaining::Unlimited
    }

    fn key_type(&self) -> RootKeyType {
        self.key_type
    }
}

#[test]
fn zero_capacity_is_refused_for_both_signers() {
    let root_err = IdempotentRootSigner::new(MockRootBackend::new(RootKeyType::Composite), 0)
        .expect_err("zero capacity must be refused");
    assert_eq!(root_err, DomainError::refused(RefusalReason::BoundExceeded));

    let log_err = IdempotentLogSigner::new(MockLogBackend::new(RootKeyType::Composite), 0)
        .expect_err("zero capacity must be refused");
    assert_eq!(log_err, DomainError::refused(RefusalReason::BoundExceeded));
}

#[test]
fn root_signer_replays_and_rejects_conflicting_request_id() {
    let mut signer =
        IdempotentRootSigner::with_default_capacity(MockRootBackend::new(RootKeyType::Composite));
    let first = signer
        .sign(req(1), SignPurpose::LogKeyCertificate, digest(0x10))
        .expect("first sign succeeds");
    let replay = signer
        .sign(req(1), SignPurpose::LogKeyCertificate, digest(0x10))
        .expect("replay succeeds");
    assert_eq!(first, replay);
    assert_eq!(signer.backend().dispatches, 1);
    assert_eq!(signer.journal_len(), 1);

    let conflict_digest = signer.sign(req(1), SignPurpose::LogKeyCertificate, digest(0x11));
    assert_eq!(
        conflict_digest,
        Err(SignFailure::PolicyDenied(
            RefusalReason::ConflictingRequestId
        ))
    );
    let conflict_purpose = signer.sign(req(1), SignPurpose::ReleaseManifest, digest(0x10));
    assert_eq!(
        conflict_purpose,
        Err(SignFailure::PolicyDenied(
            RefusalReason::ConflictingRequestId
        ))
    );
    assert_eq!(signer.backend().dispatches, 1);
}

#[test]
fn root_signer_enforces_purpose_policy_before_journal_checks() {
    let mut signer = IdempotentRootSigner::new(MockRootBackend::new(RootKeyType::Composite), 1)
        .expect("capacity 1");
    signer
        .sign(req(1), SignPurpose::LogKeyCertificate, digest(0x10))
        .expect("fills journal");

    // Even with a conflicting request ID and full journal, non-root purpose fails first.
    let err = signer.sign(req(1), SignPurpose::Checkpoint, digest(0x99));
    assert_eq!(
        err,
        Err(SignFailure::PolicyDenied(
            RefusalReason::SignArbitraryPayload
        ))
    );
    assert_eq!(signer.backend().dispatches, 1);
}

#[test]
fn log_signer_replays_and_rejects_conflicting_request_id() {
    let mut signer =
        IdempotentLogSigner::with_default_capacity(MockLogBackend::new(RootKeyType::Composite));
    let cp = checkpoint(0x20, 1);
    let first = signer
        .sign_checkpoint(req(1), cp)
        .expect("checkpoint succeeds");
    let replay = signer
        .sign_checkpoint(req(1), cp)
        .expect("checkpoint replay succeeds");
    assert_eq!(first, replay);
    assert_eq!(signer.backend().dispatches, 1);
    assert_eq!(signer.journal_len(), 1);

    // Same request ID with different checkpoint statement or land receipt is rejected.
    assert_eq!(
        signer.sign_checkpoint(req(1), checkpoint(0x21, 1)),
        Err(SignFailure::PolicyDenied(
            RefusalReason::ConflictingRequestId
        ))
    );
    assert_eq!(
        signer.sign_land_receipt(req(1), land_receipt(0x20, 0)),
        Err(SignFailure::PolicyDenied(
            RefusalReason::ConflictingRequestId
        ))
    );
    assert_eq!(signer.backend().dispatches, 1);
}

#[test]
fn unknown_outcome_latches_and_refuses_new_request_id_for_both_signers() {
    let mut root_backend = MockRootBackend::new(RootKeyType::HssL1);
    root_backend.push_outcome(Err(SignFailure::UnknownOutcome));
    let mut root_signer = IdempotentRootSigner::with_default_capacity(root_backend);

    assert_eq!(
        root_signer.sign(req(1), SignPurpose::RootRevocation, digest(0x30)),
        Err(SignFailure::UnknownOutcome)
    );
    // Replaying the same request ID returns the recorded UnknownOutcome.
    assert_eq!(
        root_signer.sign(req(1), SignPurpose::RootRevocation, digest(0x30)),
        Err(SignFailure::UnknownOutcome)
    );
    // A new request ID for the same operation is refused without dispatch.
    assert_eq!(
        root_signer.sign(req(2), SignPurpose::RootRevocation, digest(0x30)),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnknownOutcomeRetry
        ))
    );
    assert_eq!(root_signer.backend().dispatches, 1);

    let mut log_backend = MockLogBackend::new(RootKeyType::Composite);
    log_backend.push_outcome(Err(SignFailure::UnknownOutcome));
    let mut log_signer = IdempotentLogSigner::with_default_capacity(log_backend);
    let receipt = land_receipt(0x40, 5);

    assert_eq!(
        log_signer.sign_land_receipt(req(1), receipt),
        Err(SignFailure::UnknownOutcome)
    );
    assert_eq!(
        log_signer.sign_land_receipt(req(1), receipt),
        Err(SignFailure::UnknownOutcome)
    );
    assert_eq!(
        log_signer.sign_land_receipt(req(2), receipt),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnknownOutcomeRetry
        ))
    );
    assert_eq!(log_signer.backend().dispatches, 1);
}

#[test]
fn bound_exceeded_refuses_new_requests_but_allows_replay() {
    let mut root_signer =
        IdempotentRootSigner::new(MockRootBackend::new(RootKeyType::Composite), 1)
            .expect("capacity 1");
    let first = root_signer
        .sign(req(1), SignPurpose::LogKeyCertificate, digest(0x50))
        .expect("first entry fits");
    assert_eq!(
        root_signer.sign(req(2), SignPurpose::LogKeyCertificate, digest(0x51)),
        Err(SignFailure::PolicyDenied(RefusalReason::BoundExceeded))
    );
    assert_eq!(
        root_signer.sign(req(1), SignPurpose::LogKeyCertificate, digest(0x50)),
        Ok(first)
    );
    assert_eq!(root_signer.backend().dispatches, 1);

    let mut log_signer = IdempotentLogSigner::new(MockLogBackend::new(RootKeyType::Composite), 1)
        .expect("capacity 1");
    let cp1 = checkpoint(0x50, 1);
    let first_cp = log_signer
        .sign_checkpoint(req(1), cp1)
        .expect("first entry fits");
    assert_eq!(
        log_signer.sign_checkpoint(req(2), checkpoint(0x51, 2)),
        Err(SignFailure::PolicyDenied(RefusalReason::BoundExceeded))
    );
    assert_eq!(log_signer.sign_checkpoint(req(1), cp1), Ok(first_cp));
    assert_eq!(log_signer.backend().dispatches, 1);
}

#[test]
fn protocol_violation_on_mismatched_bindings_is_recorded() {
    let protocol_violation = Err(SignFailure::BackendError(BackendError::new(
        BackendErrorKind::ProtocolViolation,
    )));

    // Mismatched request_id, purpose, digest48, and key_type on IdempotentRootSigner.
    let mut root_backend = MockRootBackend::new(RootKeyType::Composite);
    root_backend.push_outcome(Ok(package(
        req(99),
        SignPurpose::LogKeyCertificate,
        digest(0x60),
        RootKeyType::Composite,
    )));
    root_backend.push_outcome(Ok(package(
        req(2),
        SignPurpose::ReleaseManifest,
        digest(0x61),
        RootKeyType::Composite,
    )));
    root_backend.push_outcome(Ok(package(
        req(3),
        SignPurpose::LogKeyCertificate,
        digest(0xff),
        RootKeyType::Composite,
    )));
    root_backend.push_outcome(Ok(package(
        req(4),
        SignPurpose::LogKeyCertificate,
        digest(0x63),
        RootKeyType::HssL1,
    )));
    let mut root_signer = IdempotentRootSigner::with_default_capacity(root_backend);

    assert_eq!(
        root_signer.sign(req(1), SignPurpose::LogKeyCertificate, digest(0x60)),
        protocol_violation
    );
    assert_eq!(
        root_signer.sign(req(2), SignPurpose::LogKeyCertificate, digest(0x61)),
        protocol_violation
    );
    assert_eq!(
        root_signer.sign(req(3), SignPurpose::LogKeyCertificate, digest(0x62)),
        protocol_violation
    );
    assert_eq!(
        root_signer.sign(req(4), SignPurpose::LogKeyCertificate, digest(0x63)),
        protocol_violation
    );
    assert_eq!(root_signer.backend().dispatches, 4);
    // Replay returns the recorded ProtocolViolation without re-dispatching.
    assert_eq!(
        root_signer.sign(req(4), SignPurpose::LogKeyCertificate, digest(0x63)),
        protocol_violation
    );
    assert_eq!(root_signer.backend().dispatches, 4);

    // Mismatched purpose on IdempotentLogSigner (backend returned LandReceipt for Checkpoint).
    let mut log_backend = MockLogBackend::new(RootKeyType::Composite);
    let cp = checkpoint(0x70, 3);
    log_backend.push_outcome(Ok(package(
        req(1),
        SignPurpose::LandReceipt,
        cp.root_hash(),
        RootKeyType::Composite,
    )));
    let mut log_signer = IdempotentLogSigner::with_default_capacity(log_backend);
    assert_eq!(log_signer.sign_checkpoint(req(1), cp), protocol_violation);
    assert_eq!(log_signer.sign_checkpoint(req(1), cp), protocol_violation);
    assert_eq!(log_signer.backend().dispatches, 1);
}

#[test]
fn retire_entry_removes_only_matching_requests_and_preserves_uncertain_operations() {
    let mut backend = MockRootBackend::new(RootKeyType::Composite);
    backend.push_outcome(Err(SignFailure::UnknownOutcome));
    let mut signer = IdempotentRootSigner::new(backend, 2).expect("capacity 2");

    // Entry 1: UnknownOutcome latches the operation.
    assert_eq!(
        signer.sign(req(1), SignPurpose::RootRevocation, digest(0x80)),
        Err(SignFailure::UnknownOutcome)
    );
    // Entry 2: normal success.
    let ok_pkg = signer
        .sign(req(2), SignPurpose::LogKeyCertificate, digest(0x81))
        .expect("second sign succeeds");
    assert_eq!(signer.journal_request_ids(), vec![req(1), req(2)]);
    assert_eq!(
        signer.journal_entry(req(2)),
        Some((SignPurpose::LogKeyCertificate, digest(0x81), Ok(ok_pkg)))
    );

    // Mismatched purpose or digest does not retire the entry.
    assert!(!signer.retire_journal_entry(req(2), SignPurpose::ReleaseManifest, digest(0x81)));
    assert!(!signer.retire_journal_entry(req(2), SignPurpose::LogKeyCertificate, digest(0x82)));
    assert!(!signer.retire_journal_entry(req(9), SignPurpose::LogKeyCertificate, digest(0x81)));
    assert_eq!(signer.journal_len(), 2);

    // Retiring matching entry 2 frees capacity.
    assert!(signer.retire_journal_entry(req(2), SignPurpose::LogKeyCertificate, digest(0x81)));
    assert_eq!(signer.journal_len(), 1);
    assert!(signer.journal_entry(req(2)).is_none());

    // Even if entry 1 is retired from `requests`, `uncertain_operations` remains latched.
    assert!(signer.retire_journal_entry(req(1), SignPurpose::RootRevocation, digest(0x80)));
    assert_eq!(signer.journal_len(), 0);
    assert_eq!(
        signer.sign(req(3), SignPurpose::RootRevocation, digest(0x80)),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnknownOutcomeRetry
        ))
    );
    assert_eq!(signer.backend().dispatches, 2);
}

#[test]
fn in_flight_conflict_precedes_bound_exceeded() {
    let mut journal = IdempotentSignJournal::<RootSignOperation>::new(1).expect("capacity 1");
    let mut backend = MockRootBackend::new(RootKeyType::Composite);
    let op1 = RootSignOperation {
        purpose: SignPurpose::LogKeyCertificate,
        digest48: digest(0x90),
    };
    let op2 = RootSignOperation {
        purpose: SignPurpose::LogKeyCertificate,
        digest48: digest(0x91),
    };

    journal
        .execute(
            &mut backend,
            req(1),
            op1,
            RootSignerBackend::key_type,
            |b, id| b.dispatch_sign(id, op1.purpose, op1.digest48),
        )
        .expect("fills journal");

    journal.in_flight = true;
    let err = journal.execute(
        &mut backend,
        req(2),
        op2,
        RootSignerBackend::key_type,
        |b, id| b.dispatch_sign(id, op2.purpose, op2.digest48),
    );
    assert_eq!(
        err,
        Err(SignFailure::PolicyDenied(RefusalReason::InFlightConflict))
    );
    assert_eq!(backend.dispatches, 1);
}
