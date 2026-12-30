use std::collections::BTreeSet;
use std::fs;

use pqvcs_hosted_service::admission::{
    ControlCredential, FixtureControlDomain, ScopedAdmissionRequest, SignedRevisionInputs,
};
use pqvcs_hosted_service::license::{
    is_pinned_vendor_issuer_key, pinned_vendor_issuer_keys, ApplianceLicensePayload,
    EnterpriseEntitlement, LicenseError, LicenseGate, LicenseTier, SignedApplianceLicense,
};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedOperation, HostedRequestId, HostedScopeService,
};
use pqvcs_server_ops::hosted_terms::{
    ExternalApprovalV1, ExternalTermsV1, G1Signature, G2Disposition, RolloutAuthority,
    TenantConsent,
};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use serde_json::json;

const BUILD: [u8; 48] = [5; 48];
const TENANT: [u8; 16] = [9; 16];
const OPERATOR: [u8; 16] = [12; 16];

fn self_hosted_fixture() -> (
    SignedRevisionInputs,
    FixtureControlDomain,
    HostedScope,
    HostedScopeService,
) {
    let scope = HostedScope::new(
        [1; 16],
        HostedRepositoryIdentity::new([2; 16], 5, b"sha384".to_vec(), b"strict".to_vec()).unwrap(),
        [3; 16],
        [4; 16],
        b"refs/heads/main".to_vec(),
    )
    .unwrap();
    let terms = ExternalTermsV1 {
        tenant_id: TENANT,
        environment: b"production".to_vec(),
        cohort: b"self-hosted-single-tenant".to_vec(),
        scope: scope.clone(),
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 1_700_000_000_000,
        effective_end_ms: 2_200_000_000_000,
        allowed_data_classes: BTreeSet::from([EvidenceClass::EnrollmentMetadata]),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"customer-dc".to_vec()],
        custodians: vec![b"custody-a".to_vec(), b"custody-b".to_vec()],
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
        recovery_targets: vec![b"rpo-zero".to_vec()],
        incident_owner: b"owner".to_vec(),
        incident_contact: b"contact".to_vec(),
        notification_deadline_ms: 10,
        escalation_deadline_ms: 20,
        legal_review: b"review".to_vec(),
        permitted_claims: b"claims".to_vec(),
        continue_criteria: b"continue".to_vec(),
        revise_criteria: b"revise".to_vec(),
        stop_criteria: b"stop".to_vec(),
    };
    let digest = terms.digest().unwrap();
    let g1 = |seed: u8| G1Signature {
        signer_identity: vec![seed],
        signer_key_id: [seed; 48],
        signed_terms_digest: digest,
        signature: vec![seed; 4],
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    };
    let approval = ExternalApprovalV1 {
        tenant_id: TENANT,
        revision: 1,
        terms_digest: digest,
        founder: g1(1),
        operations: g1(2),
        legal: g1(3),
        tenant_consent: TenantConsent {
            tenant_id: TENANT,
            revision: 1,
            accepted_at_ms: 1_700_000_000_010,
            accepted_terms_digest: digest,
            accepted: true,
            signature_valid: true,
            exact_scope: true,
            signature: vec![4],
        },
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: terms.cohort.clone(),
            terms_digest: digest,
            build_digest: BUILD,
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: 2_200_000_000_000,
        revoked_at_ms: None,
    };
    let inputs = SignedRevisionInputs::decode(
        &terms.encode_vec().unwrap(),
        &approval.encode_vec().unwrap(),
    )
    .unwrap();
    let domain = FixtureControlDomain::new([42; 16]).unwrap();

    let all_grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::PolicyPublisher,
        HostedGrant::WitnessSubmitter,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
        HostedGrant::Reviewer,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ]);
    let preview = EnrollmentPreview::new(
        scope.clone(),
        [7; 48],
        all_grants.clone(),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::WitnessOperations)
            .with(TransferKind::EvidenceRetention)
            .with(TransferKind::ReviewSharing),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::WitnessEvidence,
        ]),
        RetentionTerms {
            retention_ms: 100,
            cancellation_export_ms: 50,
        },
        [8; 48],
    )
    .unwrap();
    let mut service = HostedScopeService::new();
    let outcome = service
        .enroll(
            &HostedRequestId::new(b"enroll-pinned-root-test".to_vec()).unwrap(),
            preview,
            vec![(OPERATOR, all_grants)],
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Accepted(_)));
    (inputs, domain, scope, service)
}

#[test]
fn self_hosted_production_admission_rejects_self_signed_non_pinned_issuer_key() {
    let dir =
        std::env::temp_dir().join(format!("pqvcs-m8-pinned-root-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("keys")).expect("mkdir keys");

    let (self_signed_issuer, _) =
        KeyPair::generate_exportable(Profile::Strict).expect("generate local ML-DSA-87 key");
    assert!(
        !is_pinned_vendor_issuer_key(self_signed_issuer.public()),
        "ephemeral local key must not be in the compiled-in vendor root set"
    );
    assert!(
        !pinned_vendor_issuer_keys().is_empty(),
        "compiled-in vendor root key set must be non-empty"
    );

    let payload = ApplianceLicensePayload {
        tenant_id: TENANT,
        tier: LicenseTier::Enterprise,
        max_seats: 50,
        max_repos: 50,
        issued_at_ms: 1_750_000_000_000,
        expires_at_ms: 1_780_000_000_000,
        grace_window_ms: 7 * 24 * 60 * 60 * 1000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: std::collections::BTreeMap::new(),
    };
    let signed =
        SignedApplianceLicense::sign(payload, &self_signed_issuer).expect("sign self-signed");
    fs::write(
        dir.join("license.txt"),
        signed.encode_text().expect("encode"),
    )
    .expect("write license.txt");
    fs::write(
        dir.join("keys").join("license-issuer.pub"),
        PublicKeyFile {
            key: self_signed_issuer.public().clone(),
        }
        .encode()
        .expect("encode issuer pub"),
    )
    .expect("write license-issuer.pub");

    let (inputs, domain, scope, service) = self_hosted_fixture();
    let config = json!({
        "deploymentMode": "self-hosted-single-tenant",
        "license": {
            "file": "license.txt",
            "issuerPublicKeyFile": "keys/license-issuer.pub"
        }
    });

    let admission = super::admit(&inputs, domain, &dir, &config).expect("admit builds gate");
    assert_eq!(
        admission.license_gate().as_deref(),
        Some(&LicenseGate::Invalid(LicenseError::IssuerKeyMismatch)),
        "production self-hosted-single-tenant admission must reject issuer keys outside the compiled-in vendor root set"
    );

    let revoked = BTreeSet::new();
    let write_req = ScopedAdmissionRequest {
        credential: ControlCredential::IsolatedFixture(domain),
        caller: HostedCaller::enrolled(scope.team_id, OPERATOR),
        scope: &scope,
        operation: HostedOperation::PublishPolicy,
        tenant_id: TENANT,
        terms_revision: inputs.revision(),
        terms_digest: Some(inputs.terms_digest()),
        build_digest: Some(BUILD),
        trusted_time: Some(TimeIntervalMs::new(1_750_000_001_000, 1_750_000_001_000).unwrap()),
        revoked_signer_keys: &revoked,
    };
    let err = admission
        .admit_scoped_operation(&service, write_req, || 1u8)
        .expect_err("self-signed license must fail closed on enterprise writes");
    assert_eq!(err.code(), "ERR_LICENSE_ISSUER_MISMATCH");

    // Read-only audit inspection and export remain permanently unlocked even when license fails pinned verification.
    for unlocked_op in [HostedOperation::ExportEvidence, HostedOperation::ReadAudit] {
        let req = ScopedAdmissionRequest {
            credential: ControlCredential::IsolatedFixture(domain),
            caller: HostedCaller::enrolled(scope.team_id, OPERATOR),
            scope: &scope,
            operation: unlocked_op,
            tenant_id: TENANT,
            terms_revision: inputs.revision(),
            terms_digest: Some(inputs.terms_digest()),
            build_digest: Some(BUILD),
            trusted_time: Some(TimeIntervalMs::new(1_750_000_001_000, 1_750_000_001_000).unwrap()),
            revoked_signer_keys: &revoked,
        };
        assert!(
            admission
                .admit_scoped_operation(&service, req, || 7u8)
                .is_ok(),
            "{unlocked_op:?} must remain permanently unlocked"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn self_hosted_local_evaluation_mode_unlocks_enterprise_writes_with_local_issuer_key() {
    use pqvcs_hosted_service::license::DeploymentMode;

    let dir = std::env::temp_dir().join(format!("pqvcs-m8-local-eval-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("keys")).expect("mkdir keys");

    let (local_issuer, _) =
        KeyPair::generate_exportable(Profile::Strict).expect("generate local ML-DSA-87 key");
    assert!(!is_pinned_vendor_issuer_key(local_issuer.public()));

    let payload = ApplianceLicensePayload {
        tenant_id: TENANT,
        tier: LicenseTier::EnterprisePilot,
        max_seats: 25,
        max_repos: 25,
        issued_at_ms: 1_750_000_000_000,
        expires_at_ms: 1_780_000_000_000,
        grace_window_ms: 7 * 24 * 60 * 60 * 1000,
        entitlements: EnterpriseEntitlement::all_set(),
        extra_quotas: std::collections::BTreeMap::new(),
    };
    let signed = SignedApplianceLicense::sign(payload, &local_issuer).expect("sign local pilot");
    fs::write(
        dir.join("license.txt"),
        signed.encode_text().expect("encode"),
    )
    .expect("write license.txt");
    fs::write(
        dir.join("keys").join("license-issuer.pub"),
        PublicKeyFile {
            key: local_issuer.public().clone(),
        }
        .encode()
        .expect("encode issuer pub"),
    )
    .expect("write license-issuer.pub");

    let (inputs, domain, scope, service) = self_hosted_fixture();
    let config = json!({
        "deploymentMode": "self-hosted-local-evaluation",
        "syntheticOnly": false,
        "license": {
            "file": "license.txt",
            "issuerPublicKeyFile": "keys/license-issuer.pub"
        }
    });

    assert_eq!(
        super::parse_deployment_mode(&config).expect("parse local-evaluation mode"),
        DeploymentMode::SelfHostedLocalEvaluation
    );

    let admission = super::admit(&inputs, domain, &dir, &config).expect("admit builds gate");
    assert!(
        matches!(
            admission.license_gate().as_deref(),
            Some(LicenseGate::Verified(_))
        ),
        "self-hosted-local-evaluation must accept local issuer key"
    );

    let revoked = BTreeSet::new();
    for enterprise_op in [
        HostedOperation::PublishPolicy,
        HostedOperation::SubmitWitness,
        HostedOperation::ExportEvidence,
        HostedOperation::ReadAudit,
    ] {
        let req = ScopedAdmissionRequest {
            credential: ControlCredential::IsolatedFixture(domain),
            caller: HostedCaller::enrolled(scope.team_id, OPERATOR),
            scope: &scope,
            operation: enterprise_op,
            tenant_id: TENANT,
            terms_revision: inputs.revision(),
            terms_digest: Some(inputs.terms_digest()),
            build_digest: Some(BUILD),
            trusted_time: Some(TimeIntervalMs::new(1_750_000_001_000, 1_750_000_001_000).unwrap()),
            revoked_signer_keys: &revoked,
        };
        assert!(
            admission
                .admit_scoped_operation(&service, req, || 1u8)
                .is_ok(),
            "{enterprise_op:?} must be unlocked under self-hosted-local-evaluation"
        );
    }

    // Missing license in self-hosted-local-evaluation still fails closed on writes.
    let missing_cfg = json!({
        "deploymentMode": "self-hosted-local-evaluation",
        "syntheticOnly": false
    });
    let missing_admission =
        super::admit(&inputs, domain, &dir, &missing_cfg).expect("admit missing gate");
    let write_req = ScopedAdmissionRequest {
        credential: ControlCredential::IsolatedFixture(domain),
        caller: HostedCaller::enrolled(scope.team_id, OPERATOR),
        scope: &scope,
        operation: HostedOperation::PublishPolicy,
        tenant_id: TENANT,
        terms_revision: inputs.revision(),
        terms_digest: Some(inputs.terms_digest()),
        build_digest: Some(BUILD),
        trusted_time: Some(TimeIntervalMs::new(1_750_000_001_000, 1_750_000_001_000).unwrap()),
        revoked_signer_keys: &revoked,
    };
    let err = missing_admission
        .admit_scoped_operation(&service, write_req, || 1u8)
        .expect_err("missing license must fail closed");
    assert_eq!(err.code(), "ERR_LICENSE_MISSING");

    let _ = fs::remove_dir_all(&dir);
}
