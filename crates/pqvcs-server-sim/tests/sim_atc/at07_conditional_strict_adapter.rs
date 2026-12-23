use std::cell::RefCell;
use std::rc::Rc;

use pqvcs_server_error::error::{BackendError, BackendErrorKind};
use pqvcs_server_error::error::{RefusalReason, SignFailure};
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_hosted::conditional_strict_adapter::{
    strict_hss_root_key_id, CkmHssBackend, CkmHssDispatchError, CkmHssSignRequest,
    CkmHssSignResponse, ConditionalStrictAdapter, Pkcs11CkmHssParameters, StrictAdapterError,
};
use pqvcs_server_hosted::root_operation_recovery::{
    LeafBurnEvidence, RootBurnEvidenceVerifier, RootOperationPolicy,
};
use pqvcs_server_hosted::strict_readiness::{
    admit_strict_production_signing, StrictHsmMechanism, StrictProductionEvidence,
    StrictProductionPermit, StrictProductionQualification, StrictProductionQualificationVerifier,
    StrictQualificationApproval, StrictSigningPath,
};
use pqvcs_server_identity::sign::{Remaining, RootSignerV2, SignPurpose};
use pqvcs_server_identity::strict_cert_fixtures::{
    decode_vector, DecodedStrictHssVector, StrictHssVector, VECTOR_Q0, VECTOR_Q32767,
};
use pqvcs_server_sim::{SimFs, SimStorageOperation};

fn digest(fill: u8) -> Digest48 {
    Digest48::from_array([fill; 48])
}

struct ApproveAll;
impl StrictProductionQualificationVerifier for ApproveAll {
    fn qualify_strict_production(
        &self,
        _: &StrictProductionEvidence,
    ) -> StrictProductionQualification {
        StrictProductionQualification::new(
            StrictQualificationApproval::Approved,
            StrictQualificationApproval::Approved,
            StrictQualificationApproval::Approved,
            StrictQualificationApproval::Approved,
            StrictQualificationApproval::Approved,
        )
    }
}

fn permit(root: [u8; 48]) -> StrictProductionPermit {
    let evidence = StrictProductionEvidence::new(
        root,
        digest(1),
        digest(2),
        StrictHsmMechanism::Pkcs11V32CkmHssL1,
        digest(3),
        digest(4),
    );
    admit_strict_production_signing(
        StrictSigningPath::Hsm(Box::new(evidence)),
        Some(&ApproveAll),
    )
    .expect("permit")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Sign,
    Timeout,
    Exhausted,
    Capacity,
    WrongQ,
    WrongRemaining,
    WrongEmbeddedQ,
}

#[derive(Default)]
struct BackendState {
    mode: Option<Mode>,
    retrievable: Option<CkmHssSignResponse>,
}

struct FixtureBackend {
    vector: DecodedStrictHssVector,
    mechanism: Pkcs11CkmHssParameters,
    state: Rc<RefCell<BackendState>>,
}
impl SeamAdapter for FixtureBackend {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}
impl CkmHssBackend for FixtureBackend {
    fn mechanism_parameters(&mut self) -> Result<Pkcs11CkmHssParameters, BackendError> {
        Ok(self.mechanism)
    }
    fn public_key(&mut self) -> Result<[u8; 60], BackendError> {
        Ok(self.vector.public_key)
    }
    fn sign_ckm_hss(
        &mut self,
        request: CkmHssSignRequest,
    ) -> Result<CkmHssSignResponse, CkmHssDispatchError> {
        let mode = self.state.borrow().mode.expect("mode");
        match mode {
            Mode::Timeout => Err(CkmHssDispatchError::Timeout),
            Mode::Exhausted => Err(CkmHssDispatchError::Exhausted),
            Mode::Capacity => Err(CkmHssDispatchError::Backend(
                BackendErrorKind::CapacityExceeded,
            )),
            Mode::Sign | Mode::WrongQ | Mode::WrongRemaining | Mode::WrongEmbeddedQ => {
                let wrong = mode == Mode::WrongQ;
                let response = CkmHssSignResponse {
                    request_id: request.request_id,
                    purpose: request.purpose,
                    digest48: request.digest48,
                    returned_q: if wrong {
                        request.expected_q + 1
                    } else if mode == Mode::WrongEmbeddedQ {
                        request.expected_q
                    } else {
                        self.vector.q
                    },
                    keys_remaining: if mode == Mode::WrongRemaining {
                        32_768 - request.expected_q - 2
                    } else {
                        32_768 - request.expected_q - 1
                    },
                    signature: self.vector.signature,
                };
                self.state.borrow_mut().retrievable = Some(response.clone());
                Ok(response)
            }
        }
    }
    fn retrieve_ckm_hss(
        &mut self,
        request_id: SignRequestId,
    ) -> Result<Option<CkmHssSignResponse>, BackendError> {
        Ok(self
            .state
            .borrow()
            .retrievable
            .clone()
            .filter(|response| response.request_id == request_id))
    }
}

type Adapter = ConditionalStrictAdapter<SimFs, FixtureBackend>;

fn open_with_storage(
    mode: Mode,
    vector: &StrictHssVector,
    storage: SimFs,
) -> (Adapter, Rc<RefCell<BackendState>>) {
    let decoded = decode_vector(vector).expect("vector");
    let root = strict_hss_root_key_id(&decoded.public_key).expect("root");
    let state = Rc::new(RefCell::new(BackendState {
        mode: Some(mode),
        retrievable: None,
    }));
    let backend = FixtureBackend {
        vector: decoded,
        mechanism: Pkcs11CkmHssParameters::strict_m4(),
        state: Rc::clone(&state),
    };
    let adapter = ConditionalStrictAdapter::open(
        permit(root),
        storage,
        RootOperationPolicy {
            successor_reserve: 0,
        },
        backend,
    )
    .expect("adapter");
    (adapter, state)
}

fn open(mode: Mode, vector: &StrictHssVector) -> (Adapter, Rc<RefCell<BackendState>>) {
    open_with_storage(mode, vector, SimFs::new())
}

fn fixture_digest() -> Digest48 {
    decode_vector(&VECTOR_Q0).expect("vector").digest48
}
fn fixture_response(
    id: SignRequestId,
    purpose: SignPurpose,
    vector: &StrictHssVector,
) -> CkmHssSignResponse {
    let decoded = decode_vector(vector).expect("vector");
    CkmHssSignResponse {
        request_id: id,
        purpose,
        digest48: fixture_digest(),
        returned_q: decoded.q,
        keys_remaining: 32_768 - decoded.q - 1,
        signature: decoded.signature,
    }
}

#[test]
fn at07_positive_conditional_strict_adapter_signs_postverifies_and_replays() {
    let (mut adapter, _) = open(Mode::Sign, &VECTOR_Q0);
    let id = SignRequestId::from_u64(701);
    let package = adapter
        .sign(id, SignPurpose::LogKeyCertificate, fixture_digest())
        .expect("strict signature");
    assert_eq!(package.one_time_index(), Some(0));
    assert_eq!(package.remaining(), Remaining::Count(32_767));
    assert_eq!(adapter.dispatch_count(), 1);
    let replay = adapter
        .sign(id, SignPurpose::LogKeyCertificate, fixture_digest())
        .expect("durable replay");
    assert_eq!(replay, package);
    assert_eq!(adapter.dispatch_count(), 1);
    let inventory = adapter.inventory().expect("inventory");
    assert!(inventory.conserves_leaves());
    assert_eq!(
        (inventory.issued, inventory.reserved, inventory.remaining),
        (1, 0, 32_767)
    );
}

#[test]
fn at07_successful_request_replays_after_shared_key_restore_without_redispatch() {
    let (mut adapter, _) = open(Mode::Sign, &VECTOR_Q0);
    let id = SignRequestId::from_u64(709);
    let purpose = SignPurpose::LogKeyCertificate;
    let package = adapter
        .sign(id, purpose, fixture_digest())
        .expect("strict signature");
    let storage = adapter.into_storage();

    let (mut restored, _) = open_with_storage(Mode::Timeout, &VECTOR_Q0, storage);
    assert_eq!(restored.dispatch_count(), 0);
    assert_eq!(
        restored
            .sign(id, purpose, fixture_digest())
            .expect("durable replay"),
        package
    );
    assert_eq!(restored.dispatch_count(), 0);
    assert_eq!(
        restored.sign(id, purpose, digest(99)),
        Err(SignFailure::PolicyDenied(
            RefusalReason::ConflictingRequestId
        ))
    );
    assert_eq!(restored.dispatch_count(), 0);
}

#[test]
fn at07_timeout_fails_closed_until_original_response_is_reconciled() {
    let (mut adapter, state) = open(Mode::Timeout, &VECTOR_Q0);
    let id = SignRequestId::from_u64(702);
    let purpose = SignPurpose::WitnessConfiguration;
    assert_eq!(
        adapter.sign(id, purpose, fixture_digest()),
        Err(SignFailure::UnknownOutcome)
    );
    assert_eq!(
        adapter.sign(id, purpose, fixture_digest()),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnknownOutcomeRetry
        ))
    );
    assert_eq!(
        adapter.sign(SignRequestId::from_u64(703), purpose, fixture_digest()),
        Err(SignFailure::PolicyDenied(RefusalReason::InFlightConflict))
    );
    assert_eq!(adapter.dispatch_count(), 1);

    state.borrow_mut().retrievable = Some(fixture_response(id, purpose, &VECTOR_Q0));
    let package = adapter
        .reconcile_retrieved()
        .expect("reconcile")
        .expect("original response");
    assert_eq!(package.one_time_index(), Some(0));
    assert_eq!(adapter.dispatch_count(), 1);
    assert_eq!(
        adapter
            .sign(id, purpose, fixture_digest())
            .expect("reconciled replay"),
        package
    );
    assert_eq!(adapter.dispatch_count(), 1);
}

#[test]
fn at07_retrieval_rejects_remaining_count_mismatch_and_keeps_operation_in_flight() {
    let (mut adapter, state) = open(Mode::Timeout, &VECTOR_Q0);
    let id = SignRequestId::from_u64(710);
    let purpose = SignPurpose::LogKeyCertificate;
    assert_eq!(
        adapter.sign(id, purpose, fixture_digest()),
        Err(SignFailure::UnknownOutcome)
    );

    let mut response = fixture_response(id, purpose, &VECTOR_Q0);
    response.keys_remaining -= 1;
    state.borrow_mut().retrievable = Some(response);
    assert_eq!(
        adapter.reconcile_retrieved(),
        Err(StrictAdapterError::RetrievalMismatch)
    );
    assert_eq!(
        adapter.sign(id, purpose, fixture_digest()),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnknownOutcomeRetry
        ))
    );
    assert_eq!(adapter.dispatch_count(), 1);
}

#[test]
fn at07_retrieval_rejects_embedded_q_mismatch_and_keeps_operation_in_flight() {
    let (mut adapter, state) = open(Mode::Timeout, &VECTOR_Q0);
    let id = SignRequestId::from_u64(711);
    let purpose = SignPurpose::LogKeyCertificate;
    assert_eq!(
        adapter.sign(id, purpose, fixture_digest()),
        Err(SignFailure::UnknownOutcome)
    );

    let mut response = fixture_response(id, purpose, &VECTOR_Q32767);
    response.returned_q = 0;
    response.keys_remaining = 32_767;
    state.borrow_mut().retrievable = Some(response);
    assert_eq!(
        adapter.reconcile_retrieved(),
        Err(StrictAdapterError::RetrievalMismatch)
    );
    assert_eq!(
        adapter.sign(id, purpose, fixture_digest()),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnknownOutcomeRetry
        ))
    );
    assert_eq!(adapter.dispatch_count(), 1);
}

#[test]
fn at07_invalid_response_metadata_stays_reserved_across_restart() {
    for (mode, vector) in [
        (Mode::WrongRemaining, &VECTOR_Q0),
        (Mode::WrongEmbeddedQ, &VECTOR_Q32767),
    ] {
        let (mut adapter, _) = open(mode, vector);
        let id = SignRequestId::from_u64(712);
        let purpose = SignPurpose::LogKeyCertificate;
        assert_eq!(
            adapter.sign(id, purpose, fixture_digest()),
            Err(SignFailure::UnknownOutcome)
        );
        let inventory = adapter.inventory().expect("inventory");
        assert!(inventory.conserves_leaves());
        assert_eq!(
            (inventory.issued, inventory.reserved, inventory.remaining),
            (0, 1, 32_767)
        );
        assert_eq!(adapter.dispatch_count(), 1);

        let (mut restored, state) =
            open_with_storage(Mode::Sign, &VECTOR_Q0, adapter.into_storage());
        assert_eq!(
            restored.sign(id, purpose, fixture_digest()),
            Err(SignFailure::PolicyDenied(
                RefusalReason::UnknownOutcomeRetry
            ))
        );
        assert_eq!(
            restored.sign(SignRequestId::from_u64(713), purpose, fixture_digest()),
            Err(SignFailure::PolicyDenied(RefusalReason::InFlightConflict))
        );
        assert_eq!(restored.dispatch_count(), 0);

        state.borrow_mut().retrievable = Some(fixture_response(id, purpose, &VECTOR_Q0));
        let package = restored
            .reconcile_retrieved()
            .expect("valid reconciliation")
            .expect("original response");
        assert_eq!(package.one_time_index(), Some(0));
        assert_eq!(package.remaining(), Remaining::Count(32_767));
        assert_eq!(
            restored
                .sign(id, purpose, fixture_digest())
                .expect("replay"),
            package
        );
        assert_eq!(restored.dispatch_count(), 0);
    }
}

#[test]
fn at07_wrong_returned_q_is_unknown_and_never_redispatched() {
    let (mut adapter, _) = open(Mode::WrongQ, &VECTOR_Q0);
    let id = SignRequestId::from_u64(704);
    assert_eq!(
        adapter.sign(id, SignPurpose::LogKeyCertificate, fixture_digest()),
        Err(SignFailure::UnknownOutcome)
    );
    assert_eq!(
        adapter.sign(id, SignPurpose::LogKeyCertificate, fixture_digest()),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnknownOutcomeRetry
        ))
    );
    assert_eq!(adapter.dispatch_count(), 1);
}

struct AcceptBurn;
impl RootBurnEvidenceVerifier for AcceptBurn {
    fn verify_leaf_burn(&self, _: &LeafBurnEvidence) -> bool {
        true
    }
}

#[test]
fn at07_final_leaf_signs_once_and_exhaustion_never_wraps() {
    let (mut adapter, state) = open(Mode::Timeout, &VECTOR_Q32767);
    let burn_id = SignRequestId::from_u64(705);
    assert_eq!(
        adapter.sign(burn_id, SignPurpose::LogKeyCertificate, fixture_digest()),
        Err(SignFailure::UnknownOutcome)
    );
    let root = strict_hss_root_key_id(&decode_vector(&VECTOR_Q32767).expect("vector").public_key)
        .expect("root");
    adapter
        .reconcile_burned(
            &AcceptBurn,
            LeafBurnEvidence {
                root,
                request_id: burn_id,
                first_q: 0,
                next_q: 32_767,
                evidence_digest: [9; 48],
                proof: b"qualified-test-evidence".to_vec(),
            },
        )
        .expect("burn skipped leaves");

    state.borrow_mut().mode = Some(Mode::Sign);
    let final_id = SignRequestId::from_u64(706);
    let package = adapter
        .sign(final_id, SignPurpose::LogKeyCertificate, fixture_digest())
        .expect("final leaf");
    assert_eq!(package.one_time_index(), Some(32_767));
    assert_eq!(package.remaining(), Remaining::Count(0));
    let inventory = adapter.inventory().expect("inventory");
    assert!(inventory.conserves_leaves());
    assert_eq!(
        (inventory.burned, inventory.issued, inventory.remaining),
        (32_767, 1, 0)
    );
    assert_eq!(
        adapter.sign(
            SignRequestId::from_u64(707),
            SignPurpose::LogKeyCertificate,
            fixture_digest()
        ),
        Err(SignFailure::Exhausted)
    );
    assert_eq!(adapter.dispatch_count(), 2);
}

#[test]
fn at07_definitive_hardware_exhaustion_is_terminal_after_reopen() {
    let (mut adapter, _) = open(Mode::Exhausted, &VECTOR_Q0);
    let id = SignRequestId::from_u64(708);
    assert_eq!(
        adapter.sign(id, SignPurpose::LogKeyCertificate, fixture_digest()),
        Err(SignFailure::Exhausted)
    );
    let fresh = SignRequestId::from_u64(718);
    assert_eq!(
        adapter.sign(fresh, SignPurpose::LogKeyCertificate, fixture_digest()),
        Err(SignFailure::Exhausted)
    );
    assert_eq!(adapter.remaining(), Remaining::Count(0));
    assert_eq!(adapter.dispatch_count(), 1);
    assert_eq!(
        adapter.sign(id, SignPurpose::LogKeyCertificate, fixture_digest()),
        Err(SignFailure::Exhausted)
    );
    let inventory = adapter.inventory().expect("inventory");
    assert!(inventory.conserves_leaves());
    assert_eq!(
        (inventory.issued, inventory.reserved, inventory.remaining),
        (0, 0, 0)
    );
    assert_eq!(inventory.unavailable, 32_768);
    let mut storage = adapter.into_storage();
    storage.crash();
    let (mut restored, _) = open_with_storage(Mode::Sign, &VECTOR_Q0, storage);
    for request_id in [id, fresh, SignRequestId::from_u64(719)] {
        assert_eq!(
            restored.sign(request_id, SignPurpose::LogKeyCertificate, fixture_digest()),
            Err(SignFailure::Exhausted)
        );
    }
    assert_eq!(restored.remaining(), Remaining::Count(0));
    assert_eq!(restored.dispatch_count(), 0);
}

#[test]
fn at07_terminal_exhaustion_preserves_earlier_success_replay() {
    let (mut adapter, state) = open(Mode::Sign, &VECTOR_Q0);
    let success_id = SignRequestId::from_u64(720);
    let exhausted_id = SignRequestId::from_u64(721);
    let purpose = SignPurpose::LogKeyCertificate;
    let package = adapter
        .sign(success_id, purpose, fixture_digest())
        .expect("success");
    state.borrow_mut().mode = Some(Mode::Exhausted);
    assert_eq!(
        adapter.sign(exhausted_id, purpose, fixture_digest()),
        Err(SignFailure::Exhausted)
    );
    assert_eq!(
        adapter.sign(success_id, purpose, fixture_digest()),
        Ok(package.clone())
    );
    assert_eq!(adapter.remaining(), Remaining::Count(0));
    assert_eq!(adapter.dispatch_count(), 2);
    let mut storage = adapter.into_storage();
    storage.crash();
    let (mut restored, _) = open_with_storage(Mode::Sign, &VECTOR_Q0, storage);
    assert_eq!(
        restored.sign(success_id, purpose, fixture_digest()),
        Ok(package)
    );
    assert_eq!(
        restored.sign(exhausted_id, purpose, fixture_digest()),
        Err(SignFailure::Exhausted)
    );
    assert_eq!(
        restored.sign(SignRequestId::from_u64(722), purpose, fixture_digest()),
        Err(SignFailure::Exhausted)
    );
    assert_eq!(restored.remaining(), Remaining::Count(0));
    assert_eq!(restored.dispatch_count(), 0);
    let inventory = restored.inventory().expect("inventory");
    assert_eq!(inventory.issued, 1);
    assert_eq!(inventory.unavailable, 32_767);
    assert!(inventory.conserves_leaves());
}

#[test]
fn at07_backend_capacity_failure_does_not_exhaust_the_root() {
    let (mut adapter, state) = open(Mode::Capacity, &VECTOR_Q0);
    let id = SignRequestId::from_u64(723);
    let purpose = SignPurpose::LogKeyCertificate;
    for _ in 0..2 {
        assert_eq!(
            adapter.sign(id, purpose, fixture_digest()),
            Err(SignFailure::BackendError(BackendError::new(
                BackendErrorKind::CapacityExceeded
            )))
        );
    }
    assert_eq!(adapter.remaining(), Remaining::Count(32_768));
    assert_eq!(adapter.dispatch_count(), 1);
    state.borrow_mut().mode = Some(Mode::Sign);
    assert!(adapter
        .sign(SignRequestId::from_u64(724), purpose, fixture_digest())
        .is_ok());
    assert_eq!(adapter.dispatch_count(), 2);
}

#[test]
fn at07_head_sync_failure_recovers_live_without_duplicate_dispatch() {
    for successful_syncs in [1, 4] {
        let mut storage = SimFs::new();
        storage.inject_failure_after(
            SimStorageOperation::SyncDir,
            successful_syncs,
            pqvcs_server_error::error::StorageFailure::Cancelled,
        );
        let (mut adapter, _) = open_with_storage(Mode::Sign, &VECTOR_Q0, storage);
        let id = SignRequestId::from_u64(725);
        let purpose = SignPurpose::LogKeyCertificate;
        let expected_error = if successful_syncs == 1 {
            SignFailure::BackendError(BackendError::new(BackendErrorKind::Unavailable))
        } else {
            SignFailure::UnknownOutcome
        };
        assert_eq!(
            adapter.sign(id, purpose, fixture_digest()),
            Err(expected_error)
        );
        assert_eq!(adapter.dispatch_count(), u64::from(successful_syncs == 4));
        let package = adapter
            .sign(id, purpose, fixture_digest())
            .expect("recover live publication");
        assert_eq!(
            adapter.sign(id, purpose, fixture_digest()),
            Ok(package.clone())
        );
        assert_eq!(adapter.dispatch_count(), 1);
        let mut storage = adapter.into_storage();
        storage.crash();
        let (mut restored, _) = open_with_storage(Mode::Timeout, &VECTOR_Q0, storage);
        assert_eq!(restored.sign(id, purpose, fixture_digest()), Ok(package));
        assert_eq!(restored.dispatch_count(), 0);
    }
}

#[test]
fn at07_mutant_mechanism_refused_before_adapter_construction() {
    let decoded = decode_vector(&VECTOR_Q0).expect("vector");
    let root = strict_hss_root_key_id(&decoded.public_key).expect("root");
    let mut mechanism = Pkcs11CkmHssParameters::strict_m4();
    mechanism.levels = 2;
    let backend = FixtureBackend {
        vector: decoded,
        mechanism,
        state: Rc::new(RefCell::new(BackendState {
            mode: Some(Mode::Sign),
            retrievable: None,
        })),
    };
    assert_eq!(
        ConditionalStrictAdapter::open(
            permit(root),
            SimFs::new(),
            RootOperationPolicy {
                successor_reserve: 0
            },
            backend
        )
        .err(),
        Some(StrictAdapterError::MechanismMismatch)
    );
}
