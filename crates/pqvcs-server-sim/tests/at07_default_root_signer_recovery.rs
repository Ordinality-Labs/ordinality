use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::rand;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, PqdsaKeyPair, ECDSA_P384_SHA384_ASN1_SIGNING, ML_DSA_87_SIGNING,
};
use pqvcs_server_core::root_operation_recovery::RootOperationError;
use pqvcs_server_core::root_operation_recovery::{
    BeginRootOperation, RootOperationOutcome, RootOperationPolicy, RootOperationRecovery,
};
use pqvcs_server_core::wire::ALG_COMPOSITE_INTERIM;
use pqvcs_server_core::{
    verify_interim_composite_signature, ApprovedCompositeRootKey, CompositeRootSecret,
    DefaultRootSigner, Digest48, Profile, RootKeyType, RootPin, RootSignerV2, SignPurpose,
    SignRequestId,
};
use pqvcs_server_sim::SimFs;

fn generated_key() -> (CompositeRootSecret, Vec<u8>) {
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
    (
        CompositeRootSecret::from_slice(&secret).expect("secret wrapper"),
        public,
    )
}

fn digest(fill: u8) -> Digest48 {
    Digest48::from_array([fill; 48])
}

fn configured_signer() -> (DefaultRootSigner, RootPin) {
    let (secret, public) = generated_key();
    let pin = RootPin::new(
        [9; 16],
        Profile::Default,
        ALG_COMPOSITE_INTERIM.to_vec(),
        public,
    )
    .expect("root pin");
    let approved = ApprovedCompositeRootKey::new(pin.clone()).expect("approved pin");
    let mut signer = DefaultRootSigner::new(secret).expect("signer");
    signer.configure(approved).expect("configure");
    (signer, pin)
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

    let mut reopened = RootOperationRecovery::open(
        storage,
        root,
        RootKeyType::Composite,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen");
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
fn at07_crash_before_completion_never_blindly_redispatches_default_signer() {
    let (signer, pin) = configured_signer();
    let root = pin.root_key_id;
    let id = SignRequestId::from_u64(42);
    let purpose = SignPurpose::LogKeyCertificate;
    let digest48 = digest(42);
    let mut recovery = ledger(root);
    recovery
        .begin_operation(id, purpose, digest48)
        .expect("begin");
    let storage = recovery.into_storage();

    let mut reopened = RootOperationRecovery::open(
        storage,
        root,
        RootKeyType::Composite,
        RootOperationPolicy {
            successor_reserve: 0,
        },
    )
    .expect("reopen");
    assert_eq!(
        reopened.begin_operation(id, purpose, digest48),
        Err(RootOperationError::UnreconciledInFlight)
    );
    assert_eq!(signer.dispatch_count(), 0);
    // The signer remains configured but is not used as a retry oracle. Only an
    // externally reconciled outcome may close the in-flight ledger record.
    assert!(signer.approved_pin().is_some());
}
