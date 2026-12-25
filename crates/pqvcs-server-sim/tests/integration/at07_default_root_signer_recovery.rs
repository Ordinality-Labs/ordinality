use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::rand;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, PqdsaKeyPair, ECDSA_P384_SHA384_ASN1_SIGNING, ML_DSA_87_SIGNING,
};
use pqvcs_server_error::error::{RefusalReason, SignFailure};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::wire::ALG_COMPOSITE_INTERIM;
use pqvcs_server_hosted::default_root_signer::{
    verify_interim_composite_signature, ApprovedCompositeRootKey, DefaultRootSigner,
};
use pqvcs_server_hosted::root_operation_recovery::RootOperationError;
use pqvcs_server_hosted::root_operation_recovery::{
    BeginRootOperation, RootOperationOutcome, RootOperationPolicy, RootOperationRecovery,
};
use pqvcs_server_identity::certificate_lifecycle::RootPin;
use pqvcs_server_identity::sign::{
    CompositeRootSecret, ProvisionedCompositeRootSecret, RootKeyType, RootSignerV2, SignPurpose,
};
use pqvcs_server_sim::SimFs;

fn generated_key_bytes() -> (Vec<u8>, Vec<u8>) {
    let mut seed = [0u8; 32];
    rand::fill(&mut seed).expect("test random seed");
    let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed).expect("mldsa test key");
    let ecdsa = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).expect("ecdsa test key");
    let scalar = ecdsa.private_key().as_be_bytes().expect("test scalar");
    let mut secret = Vec::with_capacity(96);
    secret.extend_from_slice(&seed);
    secret.extend_from_slice(&[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
    secret.extend_from_slice(scalar.as_ref());
    secret.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
    let mut public = Vec::new();
    public.extend_from_slice(mldsa.public_key().as_ref());
    public.extend_from_slice(ecdsa.public_key().as_ref());
    (secret, public)
}

fn generated_key() -> (CompositeRootSecret, Vec<u8>) {
    let (secret, public) = generated_key_bytes();
    (
        CompositeRootSecret::from_slice(&secret).expect("secret wrapper"),
        public,
    )
}

fn digest(fill: u8) -> Digest48 {
    Digest48::from_array([fill; 48])
}

fn signer_from_secret(
    secret: CompositeRootSecret,
    public: &[u8],
    journal_capacity: Option<usize>,
) -> (DefaultRootSigner, RootPin) {
    let pin = RootPin::new(
        [9; 16],
        Profile::Default,
        ALG_COMPOSITE_INTERIM.to_vec(),
        public.to_vec(),
    )
    .expect("root pin");
    let provisioned =
        ProvisionedCompositeRootSecret::new(secret, ALG_COMPOSITE_INTERIM, pin.root_key_id)
            .expect("provisioned secret");
    let mut signer = match journal_capacity {
        Some(capacity) => DefaultRootSigner::with_journal_capacity(provisioned, capacity)
            .expect("signer with capacity"),
        None => DefaultRootSigner::new(provisioned).expect("signer"),
    };
    let approved = ApprovedCompositeRootKey::new(pin.clone()).expect("approved pin");
    signer.configure(approved).expect("configure");
    (signer, pin)
}

fn configured_signer() -> (DefaultRootSigner, RootPin) {
    let (secret, public) = generated_key();
    signer_from_secret(secret, &public, None)
}

fn configured_signer_with_capacity(capacity: usize) -> (DefaultRootSigner, RootPin) {
    let (secret, public) = generated_key();
    signer_from_secret(secret, &public, Some(capacity))
}

fn ledger(root: [u8; 48]) -> RootOperationRecovery<SimFs> {
    RootOperationRecovery::open(
        SimFs::new(),
        root,
        RootKeyType::Composite,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("open ledger")
}

fn reopen(storage: SimFs, root: [u8; 48]) -> RootOperationRecovery<SimFs> {
    RootOperationRecovery::open(
        storage,
        root,
        RootKeyType::Composite,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen")
}

#[test]
fn at07_default_root_signer_result_survives_recovery_restart() {
    let (mut signer, pin) = configured_signer();
    let root = pin.root_key_id;
    let id = SignRequestId::from_u64(41);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(41);
    let mut recovery = ledger(root);
    let BeginRootOperation::Dispatch(intent) = recovery
        .begin_operation(id, purpose, digest48)
        .expect("begin")
    else {
        panic!("first request must dispatch")
    };
    assert_eq!(intent.reserved_q, None);
    let package = signer.sign(id, purpose, digest48).expect("sign");
    verify_interim_composite_signature(&pin.public_key, digest48.as_bytes(), package.signature())
        .expect("cryptographic package");
    recovery
        .complete_success(id, package.clone())
        .expect("complete");
    let storage = recovery.into_storage();

    let mut reopened = reopen(storage, root);
    let retry = reopened
        .begin_operation(id, purpose, digest48)
        .expect("retry");
    assert!(
        matches!(retry, BeginRootOperation::Complete(outcome) if matches!(&*outcome, RootOperationOutcome::Success(found) if found.as_ref() == &package))
    );
    assert_eq!(signer.dispatch_count(), 1);
    assert!(reopened.inventory().is_none());
}

#[test]
fn at07_crash_after_signing_before_completion_never_blindly_redispatches() {
    let (secret_bytes, public) = generated_key_bytes();
    let first_secret = CompositeRootSecret::from_slice(&secret_bytes).expect("first secret");
    let (mut first_signer, pin) = signer_from_secret(first_secret, &public, None);
    let root = pin.root_key_id;
    let id = SignRequestId::from_u64(42);
    let purpose = SignPurpose::LogKeyCertificate;
    let digest48 = digest(42);
    let mut recovery = ledger(root);
    let BeginRootOperation::Dispatch(intent) = recovery
        .begin_operation(id, purpose, digest48)
        .expect("begin")
    else {
        panic!("first request must dispatch")
    };
    assert_eq!(intent.reserved_q, None);
    let package = first_signer.sign(id, purpose, digest48).expect("sign");
    assert_eq!(first_signer.dispatch_count(), 1);

    // Crash after the backend produced the package but before completion was
    // written, then recreate the signer from the same provisioned key material.
    let mut storage = recovery.into_storage();
    storage.crash();
    drop(first_signer);
    let second_secret = CompositeRootSecret::from_slice(&secret_bytes).expect("second secret");
    let (restarted_signer, restarted_pin) = signer_from_secret(second_secret, &public, None);
    assert_eq!(restarted_pin, pin);
    assert_eq!(restarted_signer.dispatch_count(), 0);

    let mut reopened = reopen(storage, root);
    assert_eq!(
        reopened.begin_operation(id, purpose, digest48),
        Err(RootOperationError::UnreconciledInFlight)
    );
    assert_eq!(restarted_signer.dispatch_count(), 0);
    assert_eq!(
        reopened.begin_operation(SignRequestId::from_u64(43), purpose, digest48,),
        Err(RootOperationError::InFlightConflict)
    );
    assert_eq!(restarted_signer.dispatch_count(), 0);

    // The ledger closes only through explicit reconciliation (or, in other
    // policies, quarantine), never by redispatching the fresh signer.
    reopened
        .reconcile_retrieved(package.clone())
        .expect("explicit reconciliation");
    let retry = reopened
        .begin_operation(id, purpose, digest48)
        .expect("reconciled retry");
    assert!(
        matches!(retry, BeginRootOperation::Complete(outcome) if matches!(&*outcome, RootOperationOutcome::Success(found) if found.as_ref() == &package))
    );
    assert_eq!(restarted_signer.dispatch_count(), 0);
    assert!(restarted_signer.approved_pin().is_some());
}

#[test]
fn at07_durable_handoff_retires_journal_without_losing_replay_or_conflict() {
    let (mut signer, pin) = configured_signer_with_capacity(1);
    let root = pin.root_key_id;
    let first_id = SignRequestId::from_u64(51);
    let second_id = SignRequestId::from_u64(52);
    let purpose = SignPurpose::WitnessConfiguration;
    let first_digest = digest(51);
    let mut recovery = ledger(root);

    let BeginRootOperation::Dispatch(_) = recovery
        .begin_operation(first_id, purpose, first_digest)
        .expect("first begin")
    else {
        panic!("first request must dispatch")
    };
    let first_package = signer
        .sign(first_id, purpose, first_digest)
        .expect("first sign");
    verify_interim_composite_signature(
        &pin.public_key,
        first_digest.as_bytes(),
        first_package.signature(),
    )
    .expect("first cryptographic package");
    recovery
        .complete_success(first_id, first_package.clone())
        .expect("first complete");
    assert_eq!(signer.journal_len(), 1);
    assert_eq!(
        signer.sign(second_id, purpose, digest(52)),
        Err(SignFailure::PolicyDenied(RefusalReason::BoundExceeded))
    );
    assert_eq!(signer.dispatch_count(), 1);

    let mut wrong_root_ledger = ledger([8; 48]);
    assert_eq!(
        signer.retire_durable_entries(&mut wrong_root_ledger),
        Err(RootOperationError::KeyMismatch)
    );
    assert_eq!(signer.journal_len(), 1);
    assert_eq!(
        signer.retire_durable_entries(&mut recovery),
        Ok(1),
        "exact durable success must retire the bounded local entry"
    );
    assert_eq!(signer.journal_len(), 0);

    let replay = recovery
        .begin_operation(first_id, purpose, first_digest)
        .expect("retired replay remains durable");
    assert!(
        matches!(replay, BeginRootOperation::Complete(outcome) if matches!(&*outcome, RootOperationOutcome::Success(found) if found.as_ref() == &first_package))
    );
    assert_eq!(
        recovery.begin_operation(first_id, purpose, digest(99)),
        Err(RootOperationError::ConflictingRequestId)
    );
    assert_eq!(signer.dispatch_count(), 1);

    let BeginRootOperation::Dispatch(_) = recovery
        .begin_operation(second_id, purpose, digest(52))
        .expect("second begin")
    else {
        panic!("fresh request past local capacity must dispatch")
    };
    signer
        .sign(second_id, purpose, digest(52))
        .expect("fresh request signs after durable handoff");
    assert_eq!(signer.dispatch_count(), 2);
}
