use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_hosted::root_operation_recovery::{
    BeginRootOperation, RootOperationError, RootOperationPolicy, RootOperationRecovery,
};
use pqvcs_server_hosted::strict_readiness::{
    open_strict_root_operation_recovery, StrictHsmMechanism, StrictProductionEvidence,
    StrictProductionQualification, StrictProductionQualificationVerifier,
    StrictQualificationApproval, StrictReadinessError, StrictSigningPath,
};
use pqvcs_server_identity::sign::{Remaining, VerifiedPackage, VerifiedPackageParts};
use pqvcs_server_identity::sign::{RootKeyType, SignPurpose};
use pqvcs_server_sim::{SimFs, SimStorageCounts};

fn digest(fill: u8) -> Digest48 {
    Digest48::from_array([fill; 48])
}

fn root() -> [u8; 48] {
    [9u8; 48]
}

fn evidence(root: [u8; 48], mechanism: StrictHsmMechanism) -> StrictProductionEvidence {
    StrictProductionEvidence::new(root, digest(1), digest(2), mechanism, digest(3), digest(4))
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

struct Verdict(StrictProductionQualification);

impl StrictProductionQualificationVerifier for Verdict {
    fn qualify_strict_production(
        &self,
        _evidence: &StrictProductionEvidence,
    ) -> StrictProductionQualification {
        self.0
    }
}

fn qualified() -> Verdict {
    Verdict(approved())
}

fn policy() -> RootOperationPolicy {
    RootOperationPolicy {
        successor_reserve: 1,
    }
}

fn assert_refusal_before_storage(
    path: StrictSigningPath,
    verifier: Option<&Verdict>,
    root: [u8; 48],
    expected: StrictReadinessError,
) {
    let mut fs = SimFs::new();
    let result = open_strict_root_operation_recovery(path, verifier, &mut fs, root, policy());
    assert_eq!(result.err(), Some(expected));
    assert_eq!(fs.counts(), SimStorageCounts::default());
    assert_eq!(
        fs.metadata_reads(),
        0,
        "refusal must precede even a missing-head lookup"
    );
}

#[test]
fn at07_positive_qualified_strict_hsm_can_create_durable_operation_state() {
    let mut fs = SimFs::new();
    let mut ledger = open_strict_root_operation_recovery(
        StrictSigningPath::Hsm(Box::new(evidence(
            root(),
            StrictHsmMechanism::Pkcs11V32CkmHssL1,
        ))),
        Some(&qualified()),
        &mut fs,
        root(),
        policy(),
    )
    .expect("qualified strict production startup opens the ledger");

    let dispatch = ledger
        .begin_operation(
            SignRequestId::from_u64(4601),
            SignPurpose::LogKeyCertificate,
            digest(42),
        )
        .expect("first strict root operation begins");
    assert!(matches!(dispatch, BeginRootOperation::Dispatch(_)));
    assert!(fs.counts().create_exclusive > 0 || fs.counts().publish > 0);
    assert!(
        fs.metadata_reads() > 0,
        "positive open observes its initial head lookup"
    );
}

#[test]
fn at07_mutant_raw_hss_ledger_constructor_requires_readiness_admission() {
    let mut fs = SimFs::new();
    let result = RootOperationRecovery::open(&mut fs, root(), RootKeyType::HssL1, policy());
    assert_eq!(
        result.err(),
        Some(RootOperationError::StrictAdmissionRequired)
    );
    assert_eq!(fs.metadata_reads(), 0);
}

#[test]
fn at07_mutant_success_package_from_another_root_is_not_persisted() {
    let mut fs = SimFs::new();
    let mut ledger = open_strict_root_operation_recovery(
        StrictSigningPath::Hsm(Box::new(evidence(
            root(),
            StrictHsmMechanism::Pkcs11V32CkmHssL1,
        ))),
        Some(&qualified()),
        &mut fs,
        root(),
        policy(),
    )
    .expect("qualified root opens");
    let id = SignRequestId::from_u64(4602);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(43);
    assert!(matches!(
        ledger
            .begin_operation(id, purpose, digest48)
            .expect("begin"),
        BeginRootOperation::Dispatch(_)
    ));

    let mut other_root_key = vec![0; 60];
    other_root_key[3] = 1;
    other_root_key[7] = 7;
    other_root_key[11] = 4;
    let package = VerifiedPackage::new(VerifiedPackageParts {
        request_id: id,
        purpose,
        digest48,
        key_type: RootKeyType::HssL1,
        signature: vec![0x42; 128],
        verification_key: other_root_key,
        one_time_index: Some(0),
        remaining: Remaining::Count(1),
    })
    .expect("well-shaped test package");
    assert_eq!(
        ledger.complete_success(id, package),
        Err(RootOperationError::KeyMismatch)
    );
    assert_eq!(ledger.inventory().expect("inventory").issued, 0);
}

#[test]
fn at07_mutant_completed_result_from_another_root_is_rejected_on_replay() {
    let id = SignRequestId::from_u64(4603);
    let purpose = SignPurpose::WitnessConfiguration;
    let digest48 = digest(44);
    let mut storage = SimFs::new();
    let mut unqualified = RootOperationRecovery::open_unqualified_for_simulation(
        &mut storage,
        root(),
        RootKeyType::HssL1,
        policy(),
    )
    .expect("simulation opener can reproduce a legacy stored result");
    unqualified
        .begin_operation(id, purpose, digest48)
        .expect("begin");

    let mut other_root_key = vec![0; 60];
    other_root_key[3] = 1;
    other_root_key[7] = 7;
    other_root_key[11] = 4;
    let package = VerifiedPackage::new(VerifiedPackageParts {
        request_id: id,
        purpose,
        digest48,
        key_type: RootKeyType::HssL1,
        signature: vec![0x42; 128],
        verification_key: other_root_key,
        one_time_index: Some(0),
        remaining: Remaining::Count(1),
    })
    .expect("well-shaped test package");
    unqualified
        .complete_success(id, package)
        .expect("unqualified opener persists the regression fixture");
    drop(unqualified);

    let mut strict = open_strict_root_operation_recovery(
        StrictSigningPath::Hsm(Box::new(evidence(
            root(),
            StrictHsmMechanism::Pkcs11V32CkmHssL1,
        ))),
        Some(&qualified()),
        storage,
        root(),
        policy(),
    )
    .expect("strict opener admits the matching ledger root");
    assert_eq!(
        strict
            .begin_operation(id, purpose, digest48)
            .expect_err("stored package from another root is rejected"),
        RootOperationError::KeyMismatch
    );
}

#[test]
fn at07_mutant_software_or_composite_fallback_creates_no_durable_state() {
    assert_refusal_before_storage(
        StrictSigningPath::Software,
        Some(&qualified()),
        root(),
        StrictReadinessError::SoftwareStrictProductionSigning,
    );
    assert_refusal_before_storage(
        StrictSigningPath::Composite,
        Some(&qualified()),
        root(),
        StrictReadinessError::CompositeStrictProductionSigning,
    );
}

#[test]
fn at07_mutant_absent_or_refused_hsm_qualification_creates_no_durable_state() {
    use StrictQualificationApproval as A;
    let missing_df04 = Verdict(StrictProductionQualification::new(
        A::Approved,
        A::Approved,
        A::Approved,
        A::Approved,
        A::Absent,
    ));
    assert_refusal_before_storage(
        StrictSigningPath::Hsm(Box::new(evidence(
            root(),
            StrictHsmMechanism::Pkcs11V32CkmHssL1,
        ))),
        Some(&missing_df04),
        root(),
        StrictReadinessError::Df04LabTranscriptNotApproved,
    );

    let refused_clone_evidence = Verdict(StrictProductionQualification::new(
        A::Approved,
        A::Approved,
        A::Approved,
        A::Refused,
        A::Approved,
    ));
    assert_refusal_before_storage(
        StrictSigningPath::Hsm(Box::new(evidence(
            root(),
            StrictHsmMechanism::Pkcs11V32CkmHssL1,
        ))),
        Some(&refused_clone_evidence),
        root(),
        StrictReadinessError::NoCloneRollbackNotApproved,
    );
}

#[test]
fn at07_mutant_missing_verifier_or_wrong_root_scope_creates_no_durable_state() {
    assert_refusal_before_storage(
        StrictSigningPath::Hsm(Box::new(evidence(
            root(),
            StrictHsmMechanism::Pkcs11V32CkmHssL1,
        ))),
        None,
        root(),
        StrictReadinessError::QualificationVerifierUnavailable,
    );

    let mut aliased_root = root();
    aliased_root[0] = 8;
    assert_refusal_before_storage(
        StrictSigningPath::Hsm(Box::new(evidence(
            aliased_root,
            StrictHsmMechanism::Pkcs11V32CkmHssL1,
        ))),
        Some(&qualified()),
        root(),
        StrictReadinessError::RootScopeMismatch,
    );
}

#[test]
fn at07_mutant_unsupported_hsm_mechanism_creates_no_durable_state() {
    assert_refusal_before_storage(
        StrictSigningPath::Hsm(Box::new(evidence(root(), StrictHsmMechanism::Unsupported))),
        Some(&qualified()),
        root(),
        StrictReadinessError::UnsupportedHsmMechanism,
    );
}
