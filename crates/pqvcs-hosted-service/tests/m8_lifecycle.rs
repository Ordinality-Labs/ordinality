//! M8-2.6 retained-copy lifecycle and portable-exit regression tests.
//! All timestamps are logical fixture time; no test sleeps or reads a wall clock.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use pqvcs_hosted_service::{ExpectedArchiveInventory, LifecycleWorker};
use pqvcs_hosted_store::{
    HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
};
use pqvcs_server_core::change_proof::{decode, RecordKind};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_archive::{
    preview_proof_set, ExportArtifact, HostedArchiveStore, ProofSetInput,
};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_core::storage::FenceToken;
use pqvcs_server_sim::SimArchiveStore;

#[path = "support/real_proof.rs"]
mod real_proof;

fn produced() -> &'static real_proof::ProducedProof {
    static PROOF: OnceLock<real_proof::ProducedProof> = OnceLock::new();
    PROOF.get_or_init(real_proof::produce_real_proof)
}

const ADMIN: [u8; 16] = [10; 16];
const CLIENT: [u8; 16] = [11; 16];

type PendingKey = (Vec<u8>, Vec<u8>);
type PendingValue = (Vec<u8>, [u8; 48], Option<Vec<u8>>);

#[derive(Debug, Clone, Default)]
struct TestStore {
    archive: SimArchiveStore,
    state: Option<StateSnapshot>,
    time_state: Option<StateSnapshot>,
    journal: BTreeMap<Vec<u8>, Vec<JournalEntry>>,
    pending: BTreeMap<PendingKey, PendingValue>,
    fail_commit_once: bool,
    fail_delete_after_apply_once: bool,
}

impl HostedArchiveStore for TestStore {
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.archive.stage_package(scope, id, bytes)
    }
    fn sync_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.archive.sync_staged_package(scope, id)
    }
    fn read_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.archive.read_staged_package(scope, id)
    }
    fn publish_package_no_replace(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.archive.publish_package_no_replace(scope, id, bytes)
    }
    fn sync_package_parent(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.archive.sync_package_parent(scope, id)
    }
    fn read_published_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.archive.read_published_package(scope, id)
    }
    fn delete_package(&mut self, scope: &HostedScope, id: &[u8; 48]) -> Result<(), StorageFailure> {
        if self.fail_delete_after_apply_once {
            self.fail_delete_after_apply_once = false;
            self.archive.delete_package(scope, id)?;
            return Err(StorageFailure::Timeout);
        }
        self.archive.delete_package(scope, id)
    }
}

impl HostedStateStore for TestStore {
    fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        if subject == pqvcs_hosted_service::ARCHIVE_TIME_SUBJECT {
            Ok(self.time_state.clone())
        } else {
            Ok(self.state.clone())
        }
    }

    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let time_subject = subject == pqvcs_hosted_service::ARCHIVE_TIME_SUBJECT;
        if self.fail_commit_once {
            self.fail_commit_once = false;
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: expected_revision.saturating_add(1),
            });
        }
        let current = if time_subject {
            self.time_state.as_ref()
        } else {
            self.state.as_ref()
        };
        if let Some(current) = current {
            if current.revision != expected_revision {
                return Err(StorageFailure::GenerationMismatch {
                    expected: expected_revision,
                    actual: current.revision,
                });
            }
            if current.fence != expected_fence {
                return Err(StorageFailure::FenceMismatch {
                    expected: expected_fence.get(),
                    actual: current.fence.get(),
                });
            }
        } else if expected_revision != 0 {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: 0,
            });
        }
        let revision = expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let snapshot = StateSnapshot {
            bytes: state.to_vec(),
            revision,
            fence: next_fence,
        };
        if time_subject {
            self.time_state = Some(snapshot);
        } else {
            self.state = Some(snapshot);
        }
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        let entries = self.journal.get(subject).cloned().unwrap_or_default();
        let Some(head) = self.load(subject)? else {
            return if entries.is_empty() {
                Ok(None)
            } else {
                Err(StorageFailure::Corrupted)
            };
        };
        Ok(Some(JournalSnapshot { head, entries }))
    }

    fn append_journal(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        head: &[u8],
        event: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let commit = self.commit(
            subject,
            expected_revision,
            expected_fence,
            next_fence,
            head,
            audit,
            outbox,
        )?;
        self.journal
            .entry(subject.to_vec())
            .or_default()
            .push(JournalEntry {
                sequence: commit.revision,
                payload: event.to_vec(),
            });
        Ok(commit)
    }

    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        subject: &[u8],
        request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        if let Some((prior_subject, prior_digest, _)) = self.pending.get(&key) {
            if prior_subject != subject || *prior_digest != request_digest {
                return Err(StorageFailure::AlreadyExists);
            }
        } else {
            self.pending
                .insert(key, (subject.to_vec(), request_digest, None));
        }
        Ok(())
    }

    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        request_digest: [u8; 48],
        result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        let Some((_, digest, stored)) = self.pending.get_mut(&key) else {
            return Err(StorageFailure::NotFound);
        };
        if *digest != request_digest {
            return Err(StorageFailure::AlreadyExists);
        }
        if let Some(previous) = stored {
            if previous.as_slice() != result {
                return Err(StorageFailure::AlreadyExists);
            }
        } else {
            *stored = Some(result.to_vec());
        }
        Ok(())
    }

    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        let key = (operation.to_vec(), request_id.to_vec());
        Ok(match self.pending.get(&key) {
            None => PendingResolution::Absent,
            Some((_, request_digest, None)) => PendingResolution::Pending {
                request_digest: *request_digest,
            },
            Some((_, request_digest, Some(result))) => PendingResolution::Completed {
                request_digest: *request_digest,
                result: result.clone(),
            },
        })
    }
}

fn proof_scope(team: [u8; 16]) -> HostedScope {
    let envelope = decode(&produced().proof_bytes).unwrap();
    let header = envelope.record(RecordKind::Header).unwrap();
    let repository = envelope.record(RecordKind::Repository).unwrap();
    let publication = envelope.record(RecordKind::Publication).unwrap();
    HostedScope::new(
        team,
        HostedRepositoryIdentity::new(
            repository.bytes(2).unwrap().try_into().unwrap(),
            header.uint(4).unwrap(),
            header.bytes(5).unwrap().to_vec(),
            header.bytes(6).unwrap().to_vec(),
        )
        .unwrap(),
        repository.bytes(3).unwrap().try_into().unwrap(),
        repository.bytes(4).unwrap().try_into().unwrap(),
        publication.bytes(2).unwrap().to_vec(),
    )
    .unwrap()
}

fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

struct Fixture {
    scopes: HostedScopeService,
    scope: HostedScope,
    admin: HostedCaller,
    client: HostedCaller,
}

fn input(scope: &HostedScope) -> ProofSetInput {
    ProofSetInput {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_name: "objects/proof.ocp".to_owned(),
        proof_bytes: produced().proof_bytes.clone(),
        objects: produced().objects.clone(),
        evaluation_time_ms: None,
        object_roots: vec!["objects".to_owned()],
    }
}

fn expected(input: &ProofSetInput) -> ExpectedArchiveInventory {
    let preview = preview_proof_set(input).unwrap();
    ExpectedArchiveInventory {
        objects: preview.items,
        aggregate_bytes: preview.aggregate_bytes,
    }
}

fn worker() -> LifecycleWorker<TestStore> {
    LifecycleWorker::new(TestStore::default())
}

use pqvcs_server_core::hosted_exit::{verify_export_portable, TrustedServiceTime};
use pqvcs_server_core::hosted_terms::{
    evaluate_external_admission, ExternalAdmissionContext, ExternalApprovalV1, ExternalTermsV1,
    G1Signature, G2Disposition, RolloutAuthority, TenantConsent,
};
use pqvcs_server_core::time::TimeIntervalMs;

const EXIT_NOW: u64 = 1_000;
const EXIT_RETENTION: u64 = 500;
const EXIT_CANCEL_EXPORT_SHORT: u64 = 100;
const EXIT_CANCEL_EXPORT_LONG: u64 = 1_000;
const EXIT_EXPORTER: [u8; 16] = [12; 16];

fn exit_enrollment(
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

fn exit_fixture(team: u8, cancellation_export_ms: u64) -> Fixture {
    let scope = proof_scope([team; 16]);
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

fn exit_terms(scope: &HostedScope, cancellation_export_ms: u64) -> ExternalTermsV1 {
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

fn exit_signature(terms: &ExternalTermsV1, seed: u8) -> G1Signature {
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

fn exit_approval(terms: &ExternalTermsV1) -> ExternalApprovalV1 {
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

fn admitted_exit_terms(scope: &HostedScope, cancellation_export_ms: u64) -> ExternalTermsV1 {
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

fn retain_at(
    worker: &mut LifecycleWorker<TestStore>,
    fixture: &Fixture,
    input: &ProofSetInput,
    now_ms: u64,
) -> pqvcs_server_core::hosted_archive::ArchiveReceipt {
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

fn artifact_from(
    outcome: HostOutcome<pqvcs_server_core::hosted_archive::ExportArtifact>,
) -> pqvcs_server_core::hosted_archive::ExportArtifact {
    match outcome {
        HostOutcome::Accepted(artifact) | HostOutcome::InertRetry(artifact) => artifact,
        other => panic!("export unavailable: {other:?}"),
    }
}

fn interval(lo_ms: u64, hi_ms: u64) -> TrustedServiceTime {
    TrustedServiceTime::Known(TimeIntervalMs::new(lo_ms, hi_ms).unwrap())
}

#[test]
fn m8_lifecycle_checked_intervals_gate_freeze_release_expiry_and_purge() {
    let fixture = exit_fixture(31, EXIT_CANCEL_EXPORT_LONG);
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;

    let export = artifact_from(
        worker
            .create_export_checked(
                fixture.client,
                &request("m8-freeze"),
                &fixture.scope,
                &[receipt.proof_id],
                interval(1_009, 1_010),
                &fixture.scopes,
            )
            .unwrap(),
    );
    let decoded = pqvcs_server_core::hosted_archive::verify_export_inventory(&export).unwrap();
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    assert_eq!(decoded.proof_sets.len(), 1);
    assert_eq!(decoded.proof_sets[0].objects.len(), input.objects.len() + 1);

    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-freeze"),
                interval(expiry, expiry),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));

    for (name, time) in [
        ("m8-purge-equality", interval(expiry, expiry)),
        ("m8-purge-straddling", interval(expiry, expiry + 1)),
    ] {
        let outcome = worker
            .run_purge_checked(&request(name), &fixture.scope, time)
            .unwrap();
        assert!(
            matches!(outcome, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty()),
            "purge before a complete post-expiry interval must not delete: {outcome:?}"
        );
        assert!(worker
            .store_mut()
            .archive
            .is_published(&fixture.scope, receipt.proof_id));
    }

    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-freeze"),
                interval(expiry, expiry + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
    assert!(matches!(
        worker.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("m8-freeze"),
            TrustedServiceTime::Unknown,
            &fixture.scopes,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeUnavailable)
    ));
    assert!(matches!(
        worker
            .create_export_checked(
                fixture.client,
                &request("m8-late-freeze"),
                &fixture.scope,
                &[receipt.proof_id],
                interval(expiry, expiry + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
    assert!(matches!(
        worker.run_purge_checked(
            &request("m8-purge-unknown-time"),
            &fixture.scope,
            TrustedServiceTime::Unknown,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeUnavailable)
    ));
    assert!(worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let purged = worker
        .run_purge_checked(
            &request("m8-purge-after-expiry"),
            &fixture.scope,
            interval(expiry + 1, expiry + 2),
        )
        .unwrap();
    assert!(
        matches!(purged, HostOutcome::Accepted(ref report) if report.purged_proof_ids == vec![receipt.proof_id]),
        "post-expiry purge did not purge exactly the expired proof: {purged:?}"
    );
    assert!(!worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));
    assert!(matches!(
        worker.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("m8-freeze"),
            interval(expiry + 1, expiry + 1),
            &fixture.scopes,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeRegressed)
    ));
    let restarted_store = worker.store_mut().clone();
    let mut restarted = LifecycleWorker::new(restarted_store);
    assert!(matches!(
        restarted.download_export_checked(
            fixture.client,
            &fixture.scope,
            &request("m8-freeze"),
            interval(expiry + 1, expiry + 1),
            &fixture.scopes,
        ),
        Err(pqvcs_hosted_service::LifecycleError::TimeRegressed)
    ));
}

#[test]
fn m8_lifecycle_cancellation_cutoff_and_grants_are_rechecked_on_every_delivery() {
    let mut fixture = exit_fixture(32, EXIT_CANCEL_EXPORT_SHORT);
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_SHORT);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let export = artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("m8-cancel-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );

    assert!(matches!(
        fixture
            .scopes
            .revoke_grant(
                fixture.admin,
                &fixture.scope,
                &request("m8-revoke-exporter"),
                CLIENT,
                HostedGrant::Exporter,
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("m8-cancel-export"),
                1_020,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("m8-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert_eq!(cancel.export_cutoff_ms, 1_200);
    let second_exporter = HostedCaller::enrolled(fixture.scope.team_id, EXIT_EXPORTER);
    assert!(matches!(
        worker
            .create_export(
                second_exporter,
                &request("m8-queued-after-cancel"),
                &fixture.scope,
                &[receipt.proof_id],
                1_101,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    let at_cutoff = artifact_from(
        worker
            .download_export_checked(
                second_exporter,
                &fixture.scope,
                &request("m8-cancel-export"),
                interval(cancel.export_cutoff_ms, cancel.export_cutoff_ms),
                &fixture.scopes,
            )
            .unwrap(),
    );
    assert_eq!(at_cutoff.bytes, export.bytes);
    assert!(matches!(
        worker
            .download_export_checked(
                second_exporter,
                &fixture.scope,
                &request("m8-cancel-export"),
                interval(cancel.export_cutoff_ms, cancel.export_cutoff_ms + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));
    assert!(matches!(
        worker
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("m8-cancel-export"),
                cancel.export_cutoff_ms + 1,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));
}

#[test]
fn m8_lifecycle_interrupted_purge_resumes_without_duplication_or_resurrection() {
    let fixture = exit_fixture(33, EXIT_CANCEL_EXPORT_LONG);
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;

    worker.store_mut().fail_delete_after_apply_once = true;
    assert!(worker
        .run_purge(&request("m8-interrupted-purge"), &fixture.scope, expiry + 1)
        .is_err());
    assert!(!worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let retry = worker
        .run_purge(&request("m8-interrupted-purge"), &fixture.scope, expiry + 1)
        .unwrap();
    assert!(
        matches!(retry, HostOutcome::Accepted(ref report) if report.purged_proof_ids == vec![receipt.proof_id]),
        "interrupted purge did not resume exactly once: {retry:?}"
    );
    let repeat = worker
        .run_purge(&request("m8-repeat-purge"), &fixture.scope, expiry + 2)
        .unwrap();
    assert!(
        matches!(repeat, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty()),
        "repeated purge duplicated effects: {repeat:?}"
    );

    let snapshot = worker
        .store_mut()
        .state
        .as_ref()
        .expect("committed lifecycle state")
        .bytes
        .clone();
    let service =
        pqvcs_server_core::hosted_archive::HostedArchiveService::decode_state_snapshot(&snapshot)
            .unwrap();
    assert!(matches!(
        service.read_proof_set(
            fixture.client,
            &fixture.scope,
            receipt.proof_id,
            expiry + 2,
            &fixture.scopes,
        ),
        HostOutcome::RetentionExpired
    ));
}

#[test]
fn m8_lifecycle_unsafe_and_colliding_names_are_rejected_before_worker_effects() {
    let fixture = exit_fixture(34, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let valid_expected = expected(&input);
    let mut worker = worker();

    for bad_name in [
        "../proof.ocp",
        "/proof.ocp",
        "objects//proof.ocp",
        "objects/./proof.ocp",
        "objects/../proof.ocp",
        "objects/proof?.ocp",
        "objects/proof\0.ocp",
    ] {
        let mut bad = input.clone();
        bad.proof_name = bad_name.to_owned();
        assert!(worker
            .retain_proof_set(
                fixture.client,
                &request("m8-unsafe-proof-name"),
                &bad,
                EXIT_NOW,
                &fixture.scopes,
                &valid_expected,
            )
            .is_err());
    }

    assert!(!input.objects.is_empty());
    for bad_name in [
        "../dep.bin",
        "/dep.bin",
        "objects//dep.bin",
        "objects/./dep.bin",
        "objects/../dep.bin",
        "objects/dep?.bin",
    ] {
        let mut bad = input.clone();
        bad.objects[0].name = bad_name.to_owned();
        assert!(worker
            .retain_proof_set(
                fixture.client,
                &request("m8-unsafe-object-name"),
                &bad,
                EXIT_NOW,
                &fixture.scopes,
                &valid_expected,
            )
            .is_err());
    }

    let mut collision = input.clone();
    collision.objects[0].name = input.proof_name.to_ascii_uppercase();
    assert!(worker
        .retain_proof_set(
            fixture.client,
            &request("m8-case-colliding-name"),
            &collision,
            EXIT_NOW,
            &fixture.scopes,
            &valid_expected,
        )
        .is_err());

    let store = worker.store_mut();
    assert!(store.state.is_none());
    assert!(store.pending.is_empty());
    let counts = store.archive.counts();
    assert_eq!(counts.stage, 0);
    assert_eq!(counts.publish, 0);
}

#[test]
fn m8_lifecycle_rebuilt_false_inventory_is_detected_before_portable_release() {
    let fixture = exit_fixture(35, EXIT_CANCEL_EXPORT_LONG);
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let artifact = artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("m8-inventory-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );

    let decoded = pqvcs_server_core::hosted_archive::verify_export_inventory(&artifact).unwrap();
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    let replay = verify_export_portable(&artifact.bytes).unwrap();
    assert_eq!(replay.proof_ids, vec![receipt.proof_id]);

    let mut altered_package = artifact.bytes.clone();
    let last = altered_package.len() - 1;
    altered_package[last] ^= 1;
    assert!(
        pqvcs_server_core::hosted_archive::verify_export_inventory(&ExportArtifact {
            receipt: artifact.receipt.clone(),
            bytes: altered_package,
        })
        .is_err()
    );
    let mut false_receipt = artifact.clone();
    false_receipt.receipt.object_count += 1;
    assert!(pqvcs_server_core::hosted_archive::verify_export_inventory(&false_receipt).is_err());

    let snapshot = worker
        .store_mut()
        .state
        .as_ref()
        .expect("committed lifecycle state")
        .bytes
        .clone();
    assert!(
        pqvcs_server_core::hosted_archive::HostedArchiveService::decode_state_snapshot(&snapshot)
            .is_ok()
    );
    let proof_bytes = produced().proof_bytes.as_slice();
    let proof_offset = snapshot
        .windows(proof_bytes.len())
        .position(|window| window == proof_bytes)
        .expect("archived proof bytes in lifecycle snapshot");
    let mut rebuilt = snapshot;
    rebuilt[proof_offset] ^= 1;
    assert!(
        pqvcs_server_core::hosted_archive::HostedArchiveService::decode_state_snapshot(&rebuilt)
            .is_err()
    );
}

#[test]
fn m8_lifecycle_expiry_before_cutoff_exact_and_plus_one_millisecond() {
    let fixture = exit_fixture(36, EXIT_CANCEL_EXPORT_LONG);
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;
    artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("m8-long-window-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );
    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("m8-long-window-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert!(expiry < cancel.export_cutoff_ms);

    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-long-window-export"),
                interval(expiry, expiry),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));
    assert!(matches!(
        worker
            .download_export_checked(
                fixture.client,
                &fixture.scope,
                &request("m8-long-window-export"),
                interval(expiry, expiry + 1),
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
}
