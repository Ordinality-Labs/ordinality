use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::id::Digest48;

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_hosted_lifecycle::strict_readiness::{
    admit_strict_production_signing, validate_strict_log_key_id, verify_strict_public_chain,
    StrictHsmMechanism, StrictProductionEvidence, StrictProductionQualification,
    StrictProductionQualificationVerifier, StrictQualificationApproval, StrictReadinessError,
    StrictSigningPath,
};
use pqvcs_server_identity::strict_cert_fixtures::{
    decode_vector, primary_certificate_fixture, strict_package_bytes, VECTOR_Q0,
};

fn digest(fill: u8) -> Digest48 {
    Digest48::from_array([fill; 48])
}

fn root() -> [u8; 48] {
    [7u8; 48]
}

fn evidence(mechanism: StrictHsmMechanism) -> StrictProductionEvidence {
    StrictProductionEvidence::new(
        root(),
        digest(1),
        digest(2),
        mechanism,
        digest(3),
        digest(4),
    )
}

fn approved() -> StrictProductionQualification {
    StrictProductionQualification::new(
        StrictQualificationApproval::Approved,
        StrictQualificationApproval::Approved,
        StrictQualificationApproval::Approved,
        StrictQualificationApproval::Approved,
        StrictQualificationApproval::Approved,
    )
}

struct FixedQualification(StrictProductionQualification);

impl StrictProductionQualificationVerifier for FixedQualification {
    fn qualify_strict_production(
        &self,
        _evidence: &StrictProductionEvidence,
    ) -> StrictProductionQualification {
        self.0
    }
}

struct VerifierMustNotBeCalled;

impl StrictProductionQualificationVerifier for VerifierMustNotBeCalled {
    fn qualify_strict_production(
        &self,
        _evidence: &StrictProductionEvidence,
    ) -> StrictProductionQualification {
        panic!("local refusal must happen before qualification verification")
    }
}

fn qualified_verifier() -> FixedQualification {
    FixedQualification(approved())
}

fn strict_fixture_package() -> (Vec<u8>, [u8; 60]) {
    let fixture = primary_certificate_fixture().expect("fixture");
    let vector = decode_vector(&VECTOR_Q0).expect("vector");
    let package = strict_package_bytes(&fixture.certificate_payload, vector.q, &vector.signature)
        .expect("strict package");
    (package, vector.public_key)
}

#[test]
fn at07_positive_verified_strict_public_chain_is_verification_only() {
    let (package, public_key) = strict_fixture_package();
    let verified = verify_strict_public_chain(
        &package,
        &public_key,
        &ProfileSet::singleton(Profile::Strict),
    )
    .expect("independent strict public chain verifies");
    assert_eq!(verified.certificate().q, VECTOR_Q0.q);

    // This successful public verification is not a production-signing permit:
    // software and composite custody remain separate paths and are refused.
    assert_eq!(
        admit_strict_production_signing(StrictSigningPath::Software, Some(&qualified_verifier()),),
        Err(StrictReadinessError::SoftwareStrictProductionSigning)
    );
    assert_eq!(
        admit_strict_production_signing(StrictSigningPath::Composite, Some(&qualified_verifier()),),
        Err(StrictReadinessError::CompositeStrictProductionSigning)
    );
}

#[test]
fn at07_mutant_strict_certificate_log_key_id_must_match_its_public_key() {
    let fixture = primary_certificate_fixture().expect("fixture");
    let profiles = ProfileSet::singleton(Profile::Strict);
    let mut certificate =
        pqvcs_server_identity::logkeycert_v2::decode(&fixture.certificate_payload, &profiles)
            .expect("certificate payload");
    validate_strict_log_key_id(&certificate).expect("fixture Key_ID matches");

    certificate.log_key_id[0] ^= 1;
    assert_eq!(
        validate_strict_log_key_id(&certificate),
        Err(StrictReadinessError::CertificateKeyIdMismatch)
    );
}

#[test]
fn at07_positive_all_independent_qualification_dimensions_admit_hsm() {
    let evidence = evidence(StrictHsmMechanism::Pkcs11V32CkmHssL1);
    let permit = admit_strict_production_signing(
        StrictSigningPath::Hsm(Box::new(evidence)),
        Some(&qualified_verifier()),
    )
    .expect("fully qualified strict HSM is admitted");
    assert_eq!(permit.evidence(), &evidence);
}

#[test]
fn at07_mutant_absent_verifier_fails_closed_before_state_or_badge() {
    assert_eq!(
        admit_strict_production_signing(
            StrictSigningPath::Hsm(Box::new(evidence(StrictHsmMechanism::Pkcs11V32CkmHssL1))),
            None::<&FixedQualification>,
        ),
        Err(StrictReadinessError::QualificationVerifierUnavailable)
    );
}

#[test]
fn at07_mutant_unsupported_hsm_mechanism_refuses_before_verifier() {
    assert_eq!(
        admit_strict_production_signing(
            StrictSigningPath::Hsm(Box::new(evidence(StrictHsmMechanism::Unsupported))),
            Some(&VerifierMustNotBeCalled),
        ),
        Err(StrictReadinessError::UnsupportedHsmMechanism)
    );
}

#[test]
fn at07_mutant_every_missing_qualification_dimension_has_exact_refusal() {
    use StrictQualificationApproval as A;
    let cases = [
        (
            StrictProductionQualification::new(
                A::Absent,
                A::Approved,
                A::Approved,
                A::Approved,
                A::Approved,
            ),
            StrictReadinessError::HardwareNotApproved,
        ),
        (
            StrictProductionQualification::new(
                A::Approved,
                A::Refused,
                A::Approved,
                A::Approved,
                A::Approved,
            ),
            StrictReadinessError::FirmwareNotApproved,
        ),
        (
            StrictProductionQualification::new(
                A::Approved,
                A::Approved,
                A::Absent,
                A::Approved,
                A::Approved,
            ),
            StrictReadinessError::MechanismNotApproved,
        ),
        (
            StrictProductionQualification::new(
                A::Approved,
                A::Approved,
                A::Approved,
                A::Refused,
                A::Approved,
            ),
            StrictReadinessError::NoCloneRollbackNotApproved,
        ),
        (
            StrictProductionQualification::new(
                A::Approved,
                A::Approved,
                A::Approved,
                A::Approved,
                A::Absent,
            ),
            StrictReadinessError::Df04LabTranscriptNotApproved,
        ),
    ];
    for (qualification, expected) in cases {
        assert_eq!(
            admit_strict_production_signing(
                StrictSigningPath::Hsm(Box::new(evidence(StrictHsmMechanism::Pkcs11V32CkmHssL1))),
                Some(&FixedQualification(qualification)),
            ),
            Err(expected)
        );
    }
}

#[test]
fn at07_mutant_public_chain_failure_is_not_a_production_readiness_badge() {
    let (mut package, public_key) = strict_fixture_package();
    let last = package.len() - 1;
    package[last] ^= 1;
    let error = verify_strict_public_chain(
        &package,
        &public_key,
        &ProfileSet::singleton(Profile::Strict),
    )
    .expect_err("mutated public chain must fail");
    assert!(matches!(error, StrictReadinessError::StrictCertificate(_)));
    assert_eq!(error.code(), "ERR_STRICT_PUBLIC_CHAIN_VERIFICATION");
}

#[test]
fn at07_error_codes_are_stable() {
    assert_eq!(
        StrictReadinessError::SoftwareStrictProductionSigning.code(),
        "ERR_STRICT_PRODUCTION_SOFTWARE_SIGNING"
    );
    assert_eq!(
        StrictReadinessError::CompositeStrictProductionSigning.code(),
        "ERR_STRICT_PRODUCTION_COMPOSITE_SIGNING"
    );
    assert_eq!(
        StrictReadinessError::UnsupportedHsmMechanism.code(),
        "ERR_STRICT_HSM_MECHANISM_UNSUPPORTED"
    );
    assert_eq!(
        StrictReadinessError::QualificationVerifierUnavailable.code(),
        "ERR_STRICT_QUALIFICATION_VERIFIER_UNAVAILABLE"
    );
    assert_eq!(
        StrictReadinessError::Df04LabTranscriptNotApproved.to_string(),
        "ERR_STRICT_DF04_TRANSCRIPT_NOT_APPROVED"
    );
}
