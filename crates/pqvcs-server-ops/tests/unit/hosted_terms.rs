use pqvcs_server_foundation::rec_codec::{Reader, RecordErrorKind};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};
use std::collections::BTreeSet;

use pqvcs_server_ops::hosted_terms::*;
use pqvcs_wire::hosted_enrollment::HostedRepositoryIdentity;
fn scope() -> HostedScope {
    HostedScope::new(
        [1; 16],
        HostedRepositoryIdentity::new([2; 16], 5, b"sha384".to_vec(), b"strict".to_vec()).unwrap(),
        [3; 16],
        [4; 16],
        b"main".to_vec(),
    )
    .unwrap()
}
fn terms() -> ExternalTermsV1 {
    let mut allowed = BTreeSet::new();
    allowed.insert(EvidenceClass::EnrollmentMetadata);
    ExternalTermsV1 {
        tenant_id: [9; 16],
        environment: b"production".to_vec(),
        cohort: b"tenant-a".to_vec(),
        scope: scope(),
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 10,
        effective_end_ms: 1000,
        allowed_data_classes: allowed,
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"us-east".to_vec()],
        custodians: vec![b"custody-a".to_vec()],
        key_policy: b"separate scoped keys".to_vec(),
        backup_policy: b"independent backup custody".to_vec(),
        operator_independence: b"verified failure domains".to_vec(),
        limits: b"bounded".to_vec(),
        abuse_rules: b"stop on abuse".to_vec(),
        retention_ms: 100,
        cancellation_export_ms: 50,
        purge_lag_ms: 10,
        backup_deadline_ms: 20,
        permitted_residual_markers: vec![b"deletion-marker".to_vec()],
        recovery_targets: vec![b"rpo-1h".to_vec()],
        incident_owner: b"owner".to_vec(),
        incident_contact: b"oncall".to_vec(),
        notification_deadline_ms: 10,
        escalation_deadline_ms: 20,
        legal_review: b"review-1".to_vec(),
        permitted_claims: b"claims".to_vec(),
        continue_criteria: b"continue".to_vec(),
        revise_criteria: b"revise".to_vec(),
        stop_criteria: b"stop".to_vec(),
    }
}
fn signature(seed: u8) -> G1Signature {
    G1Signature {
        signer_identity: vec![seed],
        signer_key_id: [seed; 48],
        signed_terms_digest: [7; 48],
        signature: vec![seed; 4],
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    }
}
fn signature_for(t: &ExternalTermsV1, seed: u8) -> G1Signature {
    let mut value = signature(seed);
    value.signed_terms_digest = t.digest().unwrap();
    value
}
fn approval(t: &ExternalTermsV1) -> ExternalApprovalV1 {
    ExternalApprovalV1 {
        tenant_id: t.tenant_id,
        revision: t.revision,
        terms_digest: t.digest().unwrap(),
        founder: signature_for(t, 1),
        operations: signature_for(t, 2),
        legal: signature_for(t, 3),
        tenant_consent: TenantConsent {
            tenant_id: t.tenant_id,
            revision: t.revision,
            accepted_at_ms: 11,
            accepted_terms_digest: t.digest().unwrap(),
            accepted: true,
            signature_valid: true,
            exact_scope: true,
            signature: vec![4],
        },
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: t.cohort.clone(),
            terms_digest: t.digest().unwrap(),
            build_digest: [5; 48],
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 10,
        expires_at_ms: 100,
        revoked_at_ms: None,
    }
}
fn context_interval<'a>(
    t: &'a ExternalTermsV1,
    start_ms: u64,
    end_ms: u64,
    revoked: &'a BTreeSet<[u8; 48]>,
) -> ExternalAdmissionContext<'a> {
    ExternalAdmissionContext {
        tenant_id: t.tenant_id,
        scope: &t.scope,
        revision: t.revision,
        terms_digest: Some(t.digest().unwrap()),
        build_digest: Some([5; 48]),
        trusted_time: TimeIntervalMs::new(start_ms, end_ms).unwrap(),
        revoked_signer_keys: revoked,
    }
}
fn context<'a>(
    t: &'a ExternalTermsV1,
    now: u64,
    revoked: &'a BTreeSet<[u8; 48]>,
) -> ExternalAdmissionContext<'a> {
    context_interval(t, now, now, revoked)
}
fn approval_reader<'a>(bytes: &'a [u8]) -> Reader<'a> {
    let mut reader = Reader::new(bytes);
    reader.tag(EXTERNAL_APPROVAL_TAG).unwrap();
    reader.d().unwrap();
    reader.u64().unwrap();
    reader.k().unwrap();
    reader
}
fn first_signature_flag_offset(bytes: &[u8]) -> usize {
    let mut reader = approval_reader(bytes);
    reader.b_max(MAX_SIGNER_ID_BYTES).unwrap();
    reader.k().unwrap();
    reader.k().unwrap();
    reader.b_max(MAX_SIGNATURE_BYTES).unwrap();
    reader.pos() + 7
}
fn g2_value_offset(bytes: &[u8]) -> usize {
    let mut reader = approval_reader(bytes);
    for _ in 0..3 {
        reader.b_max(MAX_SIGNER_ID_BYTES).unwrap();
        reader.k().unwrap();
        reader.k().unwrap();
        reader.b_max(MAX_SIGNATURE_BYTES).unwrap();
        for _ in 0..4 {
            reader.u64().unwrap();
        }
    }
    reader.d().unwrap();
    reader.u64().unwrap();
    reader.u64().unwrap();
    reader.k().unwrap();
    for _ in 0..3 {
        reader.u64().unwrap();
    }
    reader.b_max(MAX_SIGNATURE_BYTES).unwrap();
    reader.pos() + 7
}
#[test]
fn valid_admission_is_the_only_payload_path() {
    let t = terms();
    let a = approval(&t);
    let revoked = BTreeSet::new();
    assert_eq!(
        admit_payload(&t, &a, context(&t, 20, &revoked), || b"payload")
            .unwrap()
            .into_payload(),
        b"payload"
    );
}
#[test]
fn pending_g2_denies_before_payload() {
    let t = terms();
    let mut a = approval(&t);
    a.g2 = G2Disposition::Pending;
    let revoked = BTreeSet::new();
    assert_eq!(
        admit_payload(&t, &a, context(&t, 20, &revoked), || b"payload").unwrap_err(),
        ExternalAdmissionError::G2NotContinue
    );
}
#[test]
fn admission_matrix_fails_closed_for_missing_placeholder_altered_stale_and_wrong_scope() {
    let t = terms();
    let revoked = BTreeSet::new();

    let mut a = approval(&t);
    a.legal.signature.clear();
    assert_eq!(
        evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::MissingSigner("legal")
    );

    let mut a = approval(&t);
    a.operations.signer_identity = b"synthetic-operator".to_vec();
    assert_eq!(
        evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::MissingSigner("operations")
    );

    let mut a = approval(&t);
    a.terms_digest[0] ^= 1;
    assert_eq!(
        evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::DigestMismatch
    );

    let mut a = approval(&t);
    a.revision += 1;
    assert_eq!(
        evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::DigestMismatch
    );

    let mut wrong = context(&t, 20, &revoked);
    wrong.terms_digest = None;
    assert_eq!(
        evaluate_external_admission(&t, &approval(&t), wrong).unwrap_err(),
        ExternalAdmissionError::ScopeMismatch
    );

    let other_scope = HostedScope::new(
        [8; 16],
        HostedRepositoryIdentity::new([2; 16], 5, b"sha384".to_vec(), b"strict".to_vec()).unwrap(),
        [3; 16],
        [4; 16],
        b"main".to_vec(),
    )
    .unwrap();
    let mut wrong = context(&t, 20, &revoked);
    wrong.scope = &other_scope;
    assert_eq!(
        evaluate_external_admission(&t, &approval(&t), wrong).unwrap_err(),
        ExternalAdmissionError::ScopeMismatch
    );
}

#[test]
fn admission_rejects_wrong_tenant_revision_and_duplicate_signers() {
    let t = terms();
    let revoked = BTreeSet::new();

    let mut wrong_tenant = context(&t, 20, &revoked);
    wrong_tenant.tenant_id = [8; 16];
    assert_eq!(
        evaluate_external_admission(&t, &approval(&t), wrong_tenant).unwrap_err(),
        ExternalAdmissionError::ScopeMismatch
    );

    let mut wrong_revision = context(&t, 20, &revoked);
    wrong_revision.revision += 1;
    assert_eq!(
        evaluate_external_admission(&t, &approval(&t), wrong_revision).unwrap_err(),
        ExternalAdmissionError::ScopeMismatch
    );

    let mut wrong_tenant_approval = approval(&t);
    wrong_tenant_approval.tenant_id = [8; 16];
    assert_eq!(
        evaluate_external_admission(&t, &wrong_tenant_approval, context(&t, 20, &revoked))
            .unwrap_err(),
        ExternalAdmissionError::DigestMismatch
    );

    let mut duplicate_identity = approval(&t);
    duplicate_identity.operations.signer_identity =
        duplicate_identity.founder.signer_identity.clone();
    assert_eq!(
        evaluate_external_admission(&t, &duplicate_identity, context(&t, 20, &revoked))
            .unwrap_err(),
        ExternalAdmissionError::InvalidApproval("signer-separation")
    );

    let mut duplicate_key = approval(&t);
    duplicate_key.legal.signer_key_id = duplicate_key.founder.signer_key_id;
    assert_eq!(
        evaluate_external_admission(&t, &duplicate_key, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::InvalidApproval("signer-separation")
    );
}

#[test]
fn admission_matrix_requires_g2_continue_and_current_nonrevoked_approval() {
    let t = terms();
    let revoked = BTreeSet::new();
    for g2 in [
        G2Disposition::Revise,
        G2Disposition::Stop,
        G2Disposition::Pending,
    ] {
        let mut a = approval(&t);
        a.g2 = g2;
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::G2NotContinue
        );
    }
    let mut a = approval(&t);
    a.revoked_at_ms = Some(20);
    assert_eq!(
        evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::Revoked
    );
    let mut a = approval(&t);
    a.expires_at_ms = 20;
    assert_eq!(
        evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::Expired
    );
    let mut early = approval(&t);
    early.tenant_consent.accepted_at_ms = 9;
    assert_eq!(
        evaluate_external_admission(&t, &early, context(&t, 9, &revoked)).unwrap_err(),
        ExternalAdmissionError::Expired
    );
}

#[test]
fn signer_facts_must_be_valid_human_independent_and_exact_scope() {
    let t = terms();
    let revoked = BTreeSet::new();
    let mutations: [fn(&mut G1Signature); 5] = [
        |signature| signature.signature_valid = false,
        |signature| signature.human_verified = false,
        |signature| signature.independent = false,
        |signature| signature.exact_scope = false,
        |signature| signature.signer_key_id = [0; 48],
    ];
    for mutate in mutations {
        let mut a = approval(&t);
        mutate(&mut a.founder);
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::MissingSigner("founder")
        );
    }

    let mut a = approval(&t);
    a.operations.signed_terms_digest[0] ^= 1;
    assert_eq!(
        evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::DigestMismatch
    );
}

#[test]
fn tenant_consent_must_match_exact_terms_and_be_current() {
    let t = terms();
    let revoked = BTreeSet::new();
    let mutations: [fn(&mut TenantConsent); 7] = [
        |consent| consent.accepted = false,
        |consent| consent.tenant_id = [8; 16],
        |consent| consent.revision += 1,
        |consent| consent.signature_valid = false,
        |consent| consent.exact_scope = false,
        |consent| consent.signature.clear(),
        |consent| {
            consent.accepted_terms_digest[0] ^= 1;
        },
    ];
    for mutate in mutations {
        let mut a = approval(&t);
        mutate(&mut a.tenant_consent);
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::TenantConsentMissing
        );
    }

    let mut future = approval(&t);
    future.tenant_consent.accepted_at_ms = 21;
    assert_eq!(
        evaluate_external_admission(&t, &future, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::TenantConsentMissing
    );

    let mut uncertain = approval(&t);
    uncertain.tenant_consent.accepted_at_ms = 15;
    assert!(
        evaluate_external_admission(&t, &uncertain, context_interval(&t, 15, 20, &revoked)).is_ok()
    );
    assert_eq!(
        evaluate_external_admission(&t, &uncertain, context_interval(&t, 10, 20, &revoked))
            .unwrap_err(),
        ExternalAdmissionError::TenantConsentMissing
    );
}

#[test]
fn rollout_authority_must_cover_exact_cohort_terms_and_build() {
    let t = terms();
    let revoked = BTreeSet::new();
    let mutations: [fn(&mut RolloutAuthority); 5] = [
        |rollout| rollout.authorized = false,
        |rollout| rollout.exact_scope = false,
        |rollout| rollout.cohort = b"other-cohort".to_vec(),
        |rollout| {
            rollout.terms_digest[0] ^= 1;
        },
        |rollout| rollout.build_digest = [0; 48],
    ];
    for mutate in mutations {
        let mut a = approval(&t);
        mutate(&mut a.rollout);
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::RolloutAuthorityMissing
        );
    }

    let mut missing_pin = context(&t, 20, &revoked);
    missing_pin.build_digest = None;
    assert_eq!(
        evaluate_external_admission(&t, &approval(&t), missing_pin).unwrap_err(),
        ExternalAdmissionError::RolloutAuthorityMissing
    );
    let mut wrong_pin = context(&t, 20, &revoked);
    wrong_pin.build_digest = Some([6; 48]);
    assert_eq!(
        evaluate_external_admission(&t, &approval(&t), wrong_pin).unwrap_err(),
        ExternalAdmissionError::RolloutAuthorityMissing
    );
}

#[test]
fn trusted_time_interval_must_fit_terms_and_approval() {
    let t = terms();
    let mut a = approval(&t);
    a.tenant_consent.accepted_at_ms = 9;
    let revoked = BTreeSet::new();
    assert!(evaluate_external_admission(&t, &a, context_interval(&t, 10, 99, &revoked)).is_ok());
    for (start_ms, end_ms) in [(9, 20), (20, 100), (100, 100)] {
        assert_eq!(
            evaluate_external_admission(&t, &a, context_interval(&t, start_ms, end_ms, &revoked))
                .unwrap_err(),
            ExternalAdmissionError::Expired
        );
    }

    let mut wide = approval(&t);
    wide.expires_at_ms = 1000;
    assert!(
        evaluate_external_admission(&t, &wide, context_interval(&t, 20, 999, &revoked)).is_ok()
    );
    assert_eq!(
        evaluate_external_admission(&t, &wide, context_interval(&t, 20, 1000, &revoked))
            .unwrap_err(),
        ExternalAdmissionError::Expired
    );

    let mut revoked_during_interval = approval(&t);
    revoked_during_interval.revoked_at_ms = Some(30);
    assert!(evaluate_external_admission(
        &t,
        &revoked_during_interval,
        context_interval(&t, 20, 29, &revoked)
    )
    .is_ok());
    assert_eq!(
        evaluate_external_admission(
            &t,
            &revoked_during_interval,
            context_interval(&t, 20, 30, &revoked)
        )
        .unwrap_err(),
        ExternalAdmissionError::Revoked
    );
}

#[test]
fn terms_validation_rejects_invalid_class_sets_predecessors_and_deadline_overflow() {
    let mut empty_allowlist = terms();
    empty_allowlist.allowed_data_classes.clear();
    assert_eq!(
        empty_allowlist.validate().unwrap_err(),
        ExternalAdmissionError::InvalidTerms("data-class-set")
    );

    let mut overlapping = terms();
    overlapping
        .excluded_data_classes
        .insert(EvidenceClass::EnrollmentMetadata);
    assert_eq!(
        overlapping.validate().unwrap_err(),
        ExternalAdmissionError::InvalidTerms("data-class-set")
    );

    let mut first_with_predecessor = terms();
    first_with_predecessor.predecessor_digest[0] = 1;
    assert_eq!(
        first_with_predecessor.validate().unwrap_err(),
        ExternalAdmissionError::InvalidTerms("predecessor")
    );

    let mut later_without_predecessor = terms();
    later_without_predecessor.revision = 2;
    assert_eq!(
        later_without_predecessor.validate().unwrap_err(),
        ExternalAdmissionError::InvalidTerms("predecessor")
    );

    let mut overflowing = terms();
    overflowing.effective_start_ms = u64::MAX - 1;
    overflowing.effective_end_ms = u64::MAX;
    overflowing.retention_ms = 2;
    assert_eq!(
        overflowing.validate().unwrap_err(),
        ExternalAdmissionError::InvalidTerms("deadline")
    );
}

#[test]
fn canonical_terms_decoder_rejects_unsupported_classes_and_noncanonical_lists() {
    let t = terms();
    let bytes = t.encode_vec().unwrap();
    let mut unsupported = bytes.clone();
    let mut reader = Reader::new(&bytes);
    reader.tag(EXTERNAL_TERMS_TAG).unwrap();
    reader.d().unwrap();
    reader.b_max(MAX_TERMS_FIELD_BYTES).unwrap();
    reader.b_max(MAX_TERMS_FIELD_BYTES).unwrap();
    HostedScope::decode(&mut reader).unwrap();
    reader.u64().unwrap();
    reader.k().unwrap();
    reader.u64().unwrap();
    reader.u64().unwrap();
    reader.n().unwrap();
    unsupported[reader.pos() + 7] = 99;
    assert_eq!(
        ExternalTermsV1::decode(&unsupported).unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );

    let mut noncanonical = terms();
    noncanonical.locations = vec![b"z".to_vec(), b"a".to_vec()];
    let bytes = noncanonical.encode_vec().unwrap();
    assert_eq!(
        ExternalTermsV1::decode(&bytes).unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );
}

#[test]
fn approval_codec_rejects_invalid_flags_unknown_enums_oversized_values_and_trailing_bytes() {
    let t = terms();
    let approval = approval(&t);
    let bytes = approval.encode_vec().unwrap();
    assert_eq!(ExternalApprovalV1::decode(&bytes).unwrap(), approval);

    let mut invalid_flag = bytes.clone();
    let flag_at = first_signature_flag_offset(&invalid_flag);
    invalid_flag[flag_at] = 2;
    assert_eq!(
        ExternalApprovalV1::decode(&invalid_flag).unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );

    let mut unknown_g2 = bytes.clone();
    let g2_at = g2_value_offset(&unknown_g2);
    unknown_g2[g2_at] = 9;
    assert_eq!(
        ExternalApprovalV1::decode(&unknown_g2).unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        ExternalApprovalV1::decode(&trailing).unwrap_err().kind,
        RecordErrorKind::TrailingBytes
    );

    let mut oversized_model = approval;
    oversized_model.founder.signer_identity = vec![1; MAX_SIGNER_ID_BYTES + 1];
    let oversized = oversized_model.encode_vec().unwrap();
    assert_eq!(
        ExternalApprovalV1::decode(&oversized).unwrap_err().kind,
        RecordErrorKind::Malformed
    );
}

#[test]
fn stable_error_codes_match_decision_matrix() {
    assert_eq!(
        ExternalAdmissionError::InvalidTerms("field").code(),
        "ERR_EXTERNAL_TERMS_INVALID"
    );
    assert_eq!(
        ExternalAdmissionError::InvalidApproval("field").code(),
        "ERR_EXTERNAL_APPROVAL_INVALID"
    );
    assert_eq!(
        ExternalAdmissionError::DigestMismatch.code(),
        "ERR_EXTERNAL_TERMS_DIGEST"
    );
    assert_eq!(
        ExternalAdmissionError::ScopeMismatch.code(),
        "ERR_EXTERNAL_SCOPE"
    );
    assert_eq!(
        ExternalAdmissionError::MissingSigner("founder").code(),
        "ERR_EXTERNAL_SIGNER_MISSING"
    );
    assert_eq!(
        ExternalAdmissionError::RevokedSigner("founder").code(),
        "ERR_EXTERNAL_SIGNER_REVOKED"
    );
    assert_eq!(
        ExternalAdmissionError::TenantConsentMissing.code(),
        "ERR_EXTERNAL_TENANT_CONSENT"
    );
    assert_eq!(
        ExternalAdmissionError::G2NotContinue.code(),
        "ERR_EXTERNAL_G2"
    );
    assert_eq!(
        ExternalAdmissionError::RolloutAuthorityMissing.code(),
        "ERR_EXTERNAL_ROLLOUT"
    );
    assert_eq!(
        ExternalAdmissionError::Expired.code(),
        "ERR_EXTERNAL_APPROVAL_EXPIRED"
    );
    assert_eq!(
        ExternalAdmissionError::Revoked.code(),
        "ERR_EXTERNAL_APPROVAL_REVOKED"
    );
}

#[test]
fn payload_loader_is_never_called_when_admission_fails() {
    let t = terms();
    let mut a = approval(&t);
    a.tenant_consent.accepted = false;
    let revoked = BTreeSet::new();
    let mut loaded = false;
    let result = admit_payload(&t, &a, context(&t, 20, &revoked), || {
        loaded = true;
        b"payload"
    });
    assert_eq!(
        result.unwrap_err(),
        ExternalAdmissionError::TenantConsentMissing
    );
    assert!(!loaded);
}

#[test]
fn terms_reject_placeholders_and_nonproduction_environment() {
    let mut t = terms();
    t.operator_independence = b"placeholder evidence".to_vec();
    assert!(matches!(
        t.validate(),
        Err(ExternalAdmissionError::InvalidTerms(_))
    ));
    let mut t = terms();
    t.environment = b"staging".to_vec();
    assert_eq!(
        t.validate().unwrap_err(),
        ExternalAdmissionError::InvalidTerms("external-environment")
    );
}
#[test]
fn canonical_terms_round_trip_and_mutation_refusal() {
    let t = terms();
    let bytes = t.encode_vec().unwrap();
    assert_eq!(ExternalTermsV1::decode(&bytes).unwrap(), t);
    let mut altered = bytes;
    altered[0] ^= 1;
    assert!(ExternalTermsV1::decode(&altered).is_err());
    let approval = approval(&t);
    let approval_bytes = approval.encode_vec().unwrap();
    assert_eq!(
        ExternalApprovalV1::decode(&approval_bytes).unwrap(),
        approval
    );
}
#[test]
fn revoked_signer_and_expired_approval_deny() {
    let t = terms();
    let a = approval(&t);
    let mut revoked = BTreeSet::new();
    revoked.insert(a.founder.signer_key_id);
    assert_eq!(
        evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
        ExternalAdmissionError::RevokedSigner("founder")
    );
    let empty = BTreeSet::new();
    assert_eq!(
        evaluate_external_admission(&t, &a, context(&t, 100, &empty)).unwrap_err(),
        ExternalAdmissionError::Expired
    );
}
