use std::collections::BTreeSet;

use pqvcs_hosted_service::LifecycleWorker;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted::hosted_archive::{ArchiveReceipt, ExportArtifact, ProofSetInput};
use pqvcs_server_hosted::hosted_scope::{HostOutcome, HostedCaller, HostedScopeService};
use pqvcs_server_ops::hosted_terms::{
    evaluate_external_admission, ExternalAdmissionContext, ExternalApprovalV1, ExternalTermsV1,
    G1Signature, G2Disposition, RolloutAuthority, TenantConsent,
};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedScope, RetentionTerms, TransferChoices,
    TransferKind,
};

use crate::test_store::{
    expected, produced, proof_scope, request, Fixture, TestStore, ADMIN, CLIENT,
};

pub(crate) const EXIT_NOW: u64 = 1_000;
pub(crate) const EXIT_RETENTION: u64 = 500;
#[allow(dead_code)]
pub(crate) const EXIT_CANCEL_EXPORT_SHORT: u64 = 100;
pub(crate) const EXIT_CANCEL_EXPORT_LONG: u64 = 1_000;
pub(crate) const EXIT_EXPORTER: [u8; 16] = [12; 16];

#[allow(dead_code)]
pub(crate) fn default_exit_client_grants() -> BTreeSet<HostedGrant> {
    BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
    ])
}

pub(crate) fn exit_enrollment(
    scope: &HostedScope,
    retention_ms: u64,
    cancellation_export_ms: u64,
) -> EnrollmentPreview {
    EnrollmentPreview::new(
        scope.clone(),
        [41; 48],
        BTreeSet::from([
            HostedGrant::EnrolledReader,
            HostedGrant::PolicyPublisher,
            HostedGrant::WitnessSubmitter,
            HostedGrant::EvidenceWriter,
            HostedGrant::EvidenceReader,
            HostedGrant::Exporter,
            HostedGrant::Reviewer,
            HostedGrant::RetentionAdministrator,
            HostedGrant::AuditReader,
        ]),
        TransferChoices::none()
            .with(TransferKind::PolicyDistribution)
            .with(TransferKind::WitnessOperations)
            .with(TransferKind::EvidenceRetention)
            .with(TransferKind::ReviewSharing),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::AcwEvidence,
            EvidenceClass::WitnessEvidence,
            EvidenceClass::DependencyObjects,
            EvidenceClass::RefusalReports,
            EvidenceClass::ReviewEvents,
            EvidenceClass::ServiceAuditMetadata,
        ]),
        RetentionTerms {
            retention_ms,
            cancellation_export_ms,
        },
        [42; 48],
    )
    .unwrap()
}

pub(crate) fn exit_fixture(
    team: u8,
    cancellation_export_ms: u64,
    client_grants: BTreeSet<HostedGrant>,
) -> Fixture {
    let scope = proof_scope([team; 16]);
    let mut scopes = HostedScopeService::new();
    let admin_grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ]);
    let second_exporter_grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
    ]);
    assert!(matches!(
        scopes
            .enroll(
                &request("exit-enroll"),
                exit_enrollment(&scope, EXIT_RETENTION, cancellation_export_ms),
                vec![
                    (ADMIN, admin_grants),
                    (CLIENT, client_grants),
                    (EXIT_EXPORTER, second_exporter_grants),
                ]
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    scopes
        .set_proof_trust_anchors(&scope, produced().trust_anchors.clone())
        .unwrap();
    Fixture {
        admin: HostedCaller::enrolled(scope.team_id, ADMIN),
        client: HostedCaller::enrolled(scope.team_id, CLIENT),
        scope,
        scopes,
    }
}

#[allow(dead_code)]
pub(crate) fn exit_terms(scope: &HostedScope, cancellation_export_ms: u64) -> ExternalTermsV1 {
    ExternalTermsV1 {
        tenant_id: [9; 16],
        environment: b"production".to_vec(),
        cohort: b"m7-drill-tenant".to_vec(),
        scope: scope.clone(),
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 900,
        effective_end_ms: 2_000,
        allowed_data_classes: BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::AcceptedProofBytes,
            EvidenceClass::DependencyObjects,
        ]),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"local-custody".to_vec()],
        custodians: vec![b"backup-custodian".to_vec(), b"data-custodian".to_vec()],
        key_policy: b"separate scoped data and wrapping keys".to_vec(),
        backup_policy: b"independent backup custody with approved retirement".to_vec(),
        operator_independence: b"verified distinct failure domains".to_vec(),
        limits: b"bounded drill inventory".to_vec(),
        abuse_rules: b"stop on abuse".to_vec(),
        retention_ms: EXIT_RETENTION,
        cancellation_export_ms,
        purge_lag_ms: 10,
        backup_deadline_ms: 20,
        permitted_residual_markers: vec![b"deletion-marker".to_vec(), b"retry-marker".to_vec()],
        recovery_targets: vec![b"rpo-zero-drill".to_vec()],
        incident_owner: b"lifecycle-owner".to_vec(),
        incident_contact: b"lifecycle-contact".to_vec(),
        notification_deadline_ms: 10,
        escalation_deadline_ms: 20,
        legal_review: b"legal-review-record".to_vec(),
        permitted_claims: b"no external admission claim".to_vec(),
        continue_criteria: b"continue".to_vec(),
        revise_criteria: b"revise".to_vec(),
        stop_criteria: b"stop".to_vec(),
    }
}

#[allow(dead_code)]
pub(crate) fn exit_signature(terms: &ExternalTermsV1, seed: u8) -> G1Signature {
    G1Signature {
        signer_identity: vec![seed],
        signer_key_id: [seed; 48],
        signed_terms_digest: terms.digest().unwrap(),
        signature: vec![seed; 4],
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    }
}

#[allow(dead_code)]
pub(crate) fn exit_approval(terms: &ExternalTermsV1) -> ExternalApprovalV1 {
    ExternalApprovalV1 {
        tenant_id: terms.tenant_id,
        revision: terms.revision,
        terms_digest: terms.digest().unwrap(),
        founder: exit_signature(terms, 1),
        operations: exit_signature(terms, 2),
        legal: exit_signature(terms, 3),
        tenant_consent: TenantConsent {
            tenant_id: terms.tenant_id,
            revision: terms.revision,
            accepted_at_ms: 950,
            accepted_terms_digest: terms.digest().unwrap(),
            accepted: true,
            signature_valid: true,
            exact_scope: true,
            signature: vec![4],
        },
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: terms.cohort.clone(),
            terms_digest: terms.digest().unwrap(),
            build_digest: [5; 48],
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 950,
        expires_at_ms: 1_900,
        revoked_at_ms: None,
    }
}

#[allow(dead_code)]
pub(crate) fn admitted_exit_terms(
    scope: &HostedScope,
    cancellation_export_ms: u64,
) -> ExternalTermsV1 {
    let terms = exit_terms(scope, cancellation_export_ms);
    assert_eq!(terms.custodians.len(), 2);
    assert_ne!(terms.custodians[0], terms.custodians[1]);
    let approval = exit_approval(&terms);
    let revoked = BTreeSet::new();
    let context = ExternalAdmissionContext {
        tenant_id: terms.tenant_id,
        scope: &terms.scope,
        revision: terms.revision,
        terms_digest: Some(terms.digest().unwrap()),
        build_digest: Some([5; 48]),
        trusted_time: TimeIntervalMs::new(EXIT_NOW, EXIT_NOW).unwrap(),
        revoked_signer_keys: &revoked,
    };
    evaluate_external_admission(&terms, &approval, context).unwrap();
    terms
}

#[allow(dead_code)]
pub(crate) fn retain_at(
    worker: &mut LifecycleWorker<TestStore>,
    fixture: &Fixture,
    input: &ProofSetInput,
    now_ms: u64,
) -> ArchiveReceipt {
    let outcome = worker
        .retain_proof_set(
            fixture.client,
            &request("exit-archive"),
            input,
            now_ms,
            &fixture.scopes,
            &expected(input),
        )
        .unwrap();
    let HostOutcome::Accepted(receipt) = outcome else {
        panic!("archive failed: {outcome:?}")
    };
    receipt
}

#[allow(dead_code)]
pub(crate) fn artifact_from(outcome: HostOutcome<ExportArtifact>) -> ExportArtifact {
    match outcome {
        HostOutcome::Accepted(artifact) | HostOutcome::InertRetry(artifact) => artifact,
        other => panic!("export unavailable: {other:?}"),
    }
}
