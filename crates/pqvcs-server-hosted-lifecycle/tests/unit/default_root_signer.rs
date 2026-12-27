use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::rand;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, PqdsaKeyPair, ECDSA_P384_SHA384_ASN1_SIGNING, ML_DSA_87_SIGNING,
};

use pqvcs_server_error::error::{BackendErrorKind, RefusalReason, SignFailure};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::wire::{ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC};
use pqvcs_server_hosted_lifecycle::default_root_signer::{
    composite_root_key_id, verify_interim_composite_signature, ApprovedCompositeRootKey,
    CompositeSignatureCorruption, CompositeVerifyError, DefaultCompositeCertificateVerifier,
    DefaultRootSigner, COMPOSITE_MLDSA87_SIGNATURE_LEN, COMPOSITE_PUBLIC_KEY_LEN,
};
use pqvcs_server_identity::certificate_lifecycle::{CompositeCertificateVerifier, RootPin};
use pqvcs_server_identity::logkeycert_v2::{CertPackage, CertScope, LogKeyCertV2, RotationMode};
use pqvcs_server_identity::sign::{
    CompositeRootSecret, ProvisionedCompositeRootSecret, Remaining, RootKeyType, RootSignerV2,
    SignPurpose,
};

fn generated_key() -> (CompositeRootSecret, Vec<u8>) {
    let mut seed = [0u8; 32];
    rand::fill(&mut seed).expect("test random seed");
    let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed).expect("mldsa test key");
    let ecdsa = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).expect("ecdsa test key");
    let scalar = ecdsa.private_key().as_be_bytes().expect("test scalar");
    assert_eq!(scalar.as_ref().len(), 48);
    let mut secret = Vec::with_capacity(96);
    secret.extend_from_slice(&seed);
    secret.extend_from_slice(&[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
    secret.extend_from_slice(scalar.as_ref());
    secret.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
    assert_eq!(secret.len(), 96);
    let mut public = Vec::with_capacity(COMPOSITE_PUBLIC_KEY_LEN);
    public.extend_from_slice(mldsa.public_key().as_ref());
    public.extend_from_slice(ecdsa.public_key().as_ref());
    (
        CompositeRootSecret::from_slice(&secret).expect("secret wrapper"),
        public,
    )
}

fn digest(byte: u8) -> Digest48 {
    Digest48::from_array([byte; 48])
}

fn pin(public: &[u8], algorithm: &[u8]) -> RootPin {
    RootPin::new(
        [7; 16],
        Profile::Default,
        algorithm.to_vec(),
        public.to_vec(),
    )
    .expect("valid root pin")
}

fn approved(public: &[u8]) -> ApprovedCompositeRootKey {
    ApprovedCompositeRootKey::new(pin(public, ALG_COMPOSITE_INTERIM)).expect("approved key")
}

fn provisioned(secret: CompositeRootSecret, public: &[u8]) -> ProvisionedCompositeRootSecret {
    let key_id = composite_root_key_id(ALG_COMPOSITE_INTERIM, public).expect("interim key id");
    ProvisionedCompositeRootSecret::new(secret, ALG_COMPOSITE_INTERIM, key_id)
        .expect("provisioned secret")
}

fn cert_package(root: &RootPin, signature: Vec<u8>) -> CertPackage {
    CertPackage {
        payload: b"test-certificate-payload".to_vec(),
        cert: LogKeyCertV2 {
            domain: root.domain,
            scope: CertScope::Domain,
            kind_mask: 1,
            log_profile: Profile::Default,
            root: root.root_key_id,
            root_profile: Profile::Default,
            usage: 1,
            hash_alg: b"sha384".to_vec(),
            log_key_id: [3; 48],
            log_key_alg: b"test-log-key".to_vec(),
            log_key: vec![4; 32],
            not_before_ms: 0,
            not_after_ms: 1,
            epoch: 0,
            previous_certificate_id: Vec::new(),
            rotation_mode: RotationMode::First,
        },
        root_algorithm: root.algorithm.clone(),
        q: None,
        root_signature: signature,
    }
}

fn configured() -> (DefaultRootSigner, Vec<u8>) {
    let (secret, public) = generated_key();
    let mut signer = DefaultRootSigner::new(provisioned(secret, &public)).expect("signer");
    signer.configure(approved(&public)).expect("configure");
    (signer, public)
}

#[test]
fn at06_positive_default_root_signer_signs_and_post_verifies() {
    let (mut signer, public) = configured();
    let package = signer
        .sign(
            SignRequestId::from_u64(1),
            SignPurpose::LogKeyCertificate,
            digest(42),
        )
        .expect("signature");
    assert_eq!(package.key_type(), RootKeyType::Composite);
    assert_eq!(package.remaining(), Remaining::Unlimited);
    assert_eq!(package.one_time_index(), None);
    assert_eq!(package.verification_key(), public.as_slice());
    assert_eq!(signer.dispatch_count(), 1);
    verify_interim_composite_signature(&public, digest(42).as_bytes(), package.signature())
        .expect("post-verified signature");
    assert_eq!(
        verify_interim_composite_signature(&public, digest(43).as_bytes(), package.signature()),
        Err(CompositeVerifyError::MlDsaFailed)
    );
}

#[test]
fn at06_positive_repeat_is_idempotent_after_configuration() {
    let (mut signer, _) = configured();
    let first = signer
        .sign(
            SignRequestId::from_u64(8),
            SignPurpose::WitnessConfiguration,
            digest(50),
        )
        .expect("first");
    let repeat = signer
        .sign(
            SignRequestId::from_u64(8),
            SignPurpose::WitnessConfiguration,
            digest(50),
        )
        .expect("repeat");
    assert_eq!(repeat, first);
    assert_eq!(signer.dispatch_count(), 1);
    assert_eq!(signer.journal_len(), 1);
}

#[test]
fn at06_mutant_unconfigured_approved_key_never_dispatches() {
    let (secret, public) = generated_key();
    let mut signer = DefaultRootSigner::new(provisioned(secret, &public)).expect("signer");
    assert_eq!(
        signer.sign(
            SignRequestId::from_u64(2),
            SignPurpose::LogKeyCertificate,
            digest(1),
        ),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnconfiguredAdapter
        ))
    );
    assert_eq!(signer.dispatch_count(), 0);
    assert_eq!(signer.journal_len(), 0);
}

#[test]
fn at06_mutant_wrong_approved_public_key_is_refused_before_dispatch() {
    let (secret, public) = generated_key();
    let (_, other_public) = generated_key();
    let mut signer = DefaultRootSigner::new(provisioned(secret, &public)).expect("signer");
    assert!(signer.configure(approved(&other_public)).is_err());
    assert!(!signer.is_configured());
    assert_eq!(
        signer.sign(
            SignRequestId::from_u64(3),
            SignPurpose::LogKeyCertificate,
            digest(2),
        ),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnconfiguredAdapter
        ))
    );
    assert_eq!(signer.dispatch_count(), 0);
}

#[test]
fn at06_mutant_rfc_label_is_not_mis_signed_by_empty_context_backend() {
    let (secret, public) = generated_key();
    let mut signer = DefaultRootSigner::new(provisioned(secret, &public)).expect("signer");
    let rfc = ApprovedCompositeRootKey::new(pin(&public, ALG_COMPOSITE_RFC));
    assert!(matches!(
        rfc,
        Err(pqvcs_server_error::error::DomainError::Refused(
            RefusalReason::CapabilityUnavailable
        ))
    ));
    assert_eq!(
        signer.sign(
            SignRequestId::from_u64(4),
            SignPurpose::LogKeyCertificate,
            digest(3),
        ),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnconfiguredAdapter
        ))
    );
    assert_eq!(signer.dispatch_count(), 0);
}

#[test]
fn at06_mutant_rfc_bound_secret_is_rejected_even_with_matching_interim_pin() {
    let (secret, public) = generated_key();
    let rfc_pin = pin(&public, ALG_COMPOSITE_RFC);
    let provisioned_rfc =
        ProvisionedCompositeRootSecret::new(secret, ALG_COMPOSITE_RFC, rfc_pin.root_key_id)
            .expect("valid rfc provisioning carrier");
    assert!(matches!(
        DefaultRootSigner::new(provisioned_rfc),
        Err(pqvcs_server_error::error::DomainError::Refused(
            RefusalReason::CapabilityUnavailable
        ))
    ));
    // The same public key would be a well-formed interim pin, but that pin may
    // not relabel key material provisioned for the RFC algorithm.
    let interim = approved(&public);
    assert_eq!(interim.pin().algorithm, ALG_COMPOSITE_INTERIM);
}

#[test]
fn at06_mutant_provisioned_key_id_must_match_secret_under_same_binding() {
    let (secret, public) = generated_key();
    let rfc_key_id = pin(&public, ALG_COMPOSITE_RFC).root_key_id;
    let mismatched = ProvisionedCompositeRootSecret::new(secret, ALG_COMPOSITE_INTERIM, rfc_key_id)
        .expect("well-formed provisioning carrier");
    assert!(matches!(
        DefaultRootSigner::new(mismatched),
        Err(pqvcs_server_error::error::DomainError::Refused(
            RefusalReason::MalformedSecret
        ))
    ));
}

#[test]
fn at06_mutant_log_purpose_never_reaches_backend() {
    let (mut signer, _) = configured();
    let before = signer.dispatch_count();
    assert_eq!(
        signer.sign(
            SignRequestId::from_u64(5),
            SignPurpose::LandReceipt,
            digest(4),
        ),
        Err(SignFailure::PolicyDenied(
            RefusalReason::SignArbitraryPayload
        ))
    );
    assert_eq!(signer.dispatch_count(), before);
}

#[test]
fn at06_mutant_composite_verifier_rejects_each_half_and_bad_shape() {
    let (mut signer, public) = configured();
    let package = signer
        .sign(
            SignRequestId::from_u64(6),
            SignPurpose::LogKeyCertificate,
            digest(5),
        )
        .expect("signature");
    assert_eq!(
        verify_interim_composite_signature(
            &public[..public.len() - 1],
            digest(5).as_bytes(),
            package.signature()
        ),
        Err(CompositeVerifyError::Malformed)
    );
    assert_eq!(
        verify_interim_composite_signature(
            &public,
            digest(5).as_bytes(),
            &package.signature()[..COMPOSITE_MLDSA87_SIGNATURE_LEN]
        ),
        Err(CompositeVerifyError::Malformed)
    );
    let mut bad_mldsa = package.signature().to_vec();
    bad_mldsa[0] ^= 1;
    assert_eq!(
        verify_interim_composite_signature(&public, digest(5).as_bytes(), &bad_mldsa),
        Err(CompositeVerifyError::MlDsaFailed)
    );
    let mut bad_ecdsa = package.signature().to_vec();
    let last = bad_ecdsa.len() - 1;
    bad_ecdsa[last] ^= 1;
    assert_eq!(
        verify_interim_composite_signature(&public, digest(5).as_bytes(), &bad_ecdsa),
        Err(CompositeVerifyError::EcdsaFailed)
    );
}

fn corrupt_half_never_escapes_postverification(
    corruption: CompositeSignatureCorruption,
    request_id: SignRequestId,
) {
    let (mut signer, _) = configured();
    signer.inject_signature_corruption_for_test(corruption);
    let result = signer.sign(request_id, SignPurpose::LogKeyCertificate, digest(90));
    assert!(
        matches!(
            result,
            Err(SignFailure::BackendError(error))
                if error.kind() == BackendErrorKind::ProtocolViolation
        ),
        "corrupt signature must be withheld as a backend failure"
    );
    assert_eq!(signer.dispatch_count(), 1);
}

#[test]
fn at06_mutant_postverification_withholds_corrupt_mldsa_half() {
    corrupt_half_never_escapes_postverification(
        CompositeSignatureCorruption::MlDsa,
        SignRequestId::from_u64(12),
    );
}

#[test]
fn at06_mutant_postverification_withholds_corrupt_ecdsa_half() {
    corrupt_half_never_escapes_postverification(
        CompositeSignatureCorruption::Ecdsa,
        SignRequestId::from_u64(13),
    );
}

#[test]
fn at06_secret_is_not_exported_or_printed() {
    let (secret, public) = generated_key();
    let secret_hex = secret
        .expose_secret()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut signer = DefaultRootSigner::new(provisioned(secret, &public)).expect("signer");
    signer.configure(approved(&public)).expect("configure");
    let debug = format!("{signer:?}");
    assert!(!debug.contains(&secret_hex));
    assert!(debug.len() < 200, "{debug}");
}

#[test]
fn at06_positive_certificate_verifier_accepts_exact_interim_package() {
    let (mut signer, public) = configured();
    let root = pin(&public, ALG_COMPOSITE_INTERIM);
    let signed = signer
        .sign(
            SignRequestId::from_u64(9),
            SignPurpose::LogKeyCertificate,
            digest(60),
        )
        .expect("signature");
    let package = cert_package(&root, signed.signature().to_vec());
    DefaultCompositeCertificateVerifier
        .verify_certificate(&package, digest(60).as_bytes(), &root)
        .expect("exact certificate signature");

    let mut wrong_digest_package = package.clone();
    wrong_digest_package.root_signature = signed.signature().to_vec();
    assert!(DefaultCompositeCertificateVerifier
        .verify_certificate(&wrong_digest_package, digest(61).as_bytes(), &root)
        .is_err());
    let mut strict_q = package;
    strict_q.q = Some(0);
    assert!(DefaultCompositeCertificateVerifier
        .verify_certificate(&strict_q, digest(60).as_bytes(), &root)
        .is_err());
}

#[test]
fn at06_mutant_conflicting_reconfiguration_is_refused_without_dispatch() {
    let (mut signer, _) = configured();
    let (_, other_public) = generated_key();
    let before = signer.dispatch_count();
    assert!(signer.configure(approved(&other_public)).is_err());
    assert!(signer
        .sign(
            SignRequestId::from_u64(10),
            SignPurpose::LogKeyCertificate,
            digest(70),
        )
        .is_ok());
    assert_eq!(signer.dispatch_count(), before + 1);
}

#[test]
fn at06_mutant_conflicting_request_id_is_replayed_as_conflict_before_dispatch() {
    let (mut signer, _) = configured();
    signer
        .sign(
            SignRequestId::from_u64(11),
            SignPurpose::LogKeyCertificate,
            digest(80),
        )
        .expect("first");
    let before = signer.dispatch_count();
    assert_eq!(
        signer.sign(
            SignRequestId::from_u64(11),
            SignPurpose::LogKeyCertificate,
            digest(81),
        ),
        Err(SignFailure::PolicyDenied(
            RefusalReason::ConflictingRequestId
        ))
    );
    assert_eq!(signer.dispatch_count(), before);
}
