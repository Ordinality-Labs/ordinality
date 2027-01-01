//! Regression tests verifying that lifecycle proof-set retention decodes
//! `input.proof_bytes` exactly once via `retain_proof_set_with_bundle`.

use std::collections::BTreeSet;

use pqvcs_hosted_service::LifecycleTransactionContext;
use pqvcs_server_hosted_runtime::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted_runtime::hosted_scope::{HostOutcome, HostedCaller, HostedScopeService};
use pqvcs_server_proofs_change::offline_bundle::change_proof_bundle_decode_count;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedScope, RetentionTerms, TransferChoices,
    TransferKind,
};

use crate::support::test_store::{
    expected, input, produced, proof_scope, request, worker, Fixture, ADMIN, CLIENT,
};

const NOW: u64 = 10_000;
const RETENTION: u64 = 1_209_600_000;
const CANCEL_EXPORT: u64 = 300_000;

fn enrollment(scope: &HostedScope) -> EnrollmentPreview {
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
            retention_ms: RETENTION,
            cancellation_export_ms: CANCEL_EXPORT,
        },
        [42; 48],
    )
    .expect("enrollment preview")
}

fn fixture(team_id: [u8; 16]) -> Fixture {
    let scope = proof_scope(team_id);
    let mut scopes = HostedScopeService::new();
    let admin_grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ]);
    let client_grants = BTreeSet::from([
        HostedGrant::EnrolledReader,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
    ]);
    assert!(matches!(
        scopes
            .enroll(
                &request("enroll"),
                enrollment(&scope),
                vec![(ADMIN, admin_grants), (CLIENT, client_grants)]
            )
            .expect("enroll"),
        HostOutcome::Accepted(_)
    ));
    scopes
        .set_proof_trust_anchors(&scope, produced().trust_anchors.clone())
        .expect("set proof trust anchors");
    Fixture {
        admin: HostedCaller::enrolled(scope.team_id, ADMIN),
        client: HostedCaller::enrolled(scope.team_id, CLIENT),
        scope,
        scopes,
    }
}

#[test]
fn lifecycle_retain_proof_set_decodes_bundle_exactly_once() {
    let fixture = fixture([0xA1; 16]);
    let proof_input = input(&fixture.scope);
    let inv = expected(&proof_input);
    let req = request("single-decode-retain");
    let mut w = worker();

    let before = change_proof_bundle_decode_count();
    let outcome = w
        .retain_proof_set(
            fixture.client,
            &req,
            &proof_input,
            NOW,
            &fixture.scopes,
            &inv,
        )
        .expect("retain_proof_set succeeds");
    let after = change_proof_bundle_decode_count();

    assert!(matches!(outcome, HostOutcome::Accepted(_)));
    assert_eq!(
        after - before,
        1,
        "LifecycleWorker::retain_proof_set must decode input.proof_bytes exactly once"
    );
}

#[test]
fn lifecycle_retain_proof_set_checked_with_context_decodes_bundle_exactly_once() {
    let fixture = fixture([0xA2; 16]);
    let proof_input = input(&fixture.scope);
    let inv = expected(&proof_input);
    let req = request("single-decode-retain-checked");
    let w = worker();
    let time = TrustedServiceTime::at(NOW);
    let tx_ctx = LifecycleTransactionContext {
        actor: "client".to_owned(),
        scope: fixture.scope.clone(),
        request_digest: [0x11; 48],
    };

    let before = change_proof_bundle_decode_count();
    let outcome = w
        .retain_proof_set_checked_with_context(
            fixture.client,
            &req,
            &proof_input,
            time,
            &fixture.scopes,
            &inv,
            tx_ctx,
        )
        .expect("retain_proof_set_checked_with_context succeeds");
    let after = change_proof_bundle_decode_count();

    assert!(matches!(outcome, HostOutcome::Accepted(_)));
    assert_eq!(
        after - before,
        1,
        "LifecycleWorker::retain_proof_set_checked_with_context must decode input.proof_bytes exactly once"
    );
}
