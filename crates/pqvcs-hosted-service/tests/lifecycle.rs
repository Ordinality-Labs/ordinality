//! Targeted M7-2.2 durable lifecycle tests. All timestamps are logical fixture
//! time; no test sleeps or reads a wall clock.

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_hosted_service::{ExpectedArchiveInventory, LifecycleWorker};
use pqvcs_hosted_store::{HostedStateStore, PendingResolution, StateCommit, StateSnapshot};
use pqvcs_server_core::change_proof::{decode, sha384, RecordKind};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_archive::{
    preview_proof_set, ArchiveObjectKind, HostedArchiveStore, ProofSetInput,
};
use pqvcs_server_core::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};
use pqvcs_server_core::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_core::storage::FenceToken;
use pqvcs_server_sim::{SimArchiveOperation, SimArchiveStore};

const PROOF: &[u8] = include_bytes!("../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");
const NOW: u64 = 10_000;
const RETENTION: u64 = 1_209_600_000;
const CANCEL_EXPORT: u64 = 300_000;
const ADMIN: [u8; 16] = [10; 16];
const CLIENT: [u8; 16] = [11; 16];

type PendingKey = (Vec<u8>, Vec<u8>);
type PendingValue = (Vec<u8>, [u8; 48], Option<Vec<u8>>);

#[derive(Debug, Clone, Default)]
struct TestStore {
    archive: SimArchiveStore,
    state: Option<StateSnapshot>,
    pending: BTreeMap<PendingKey, PendingValue>,
    fail_commit_once: bool,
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
        self.archive.delete_package(scope, id)
    }
}

impl HostedStateStore for TestStore {
    fn load(&mut self, _subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        Ok(self.state.clone())
    }

    fn commit(
        &mut self,
        _subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        if self.fail_commit_once {
            self.fail_commit_once = false;
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: expected_revision.saturating_add(1),
            });
        }
        if let Some(current) = &self.state {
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
        self.state = Some(StateSnapshot {
            bytes: state.to_vec(),
            revision,
            fence: next_fence,
        });
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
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
    let envelope = decode(PROOF).unwrap();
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

fn fixture() -> Fixture {
    let scope = proof_scope([1; 16]);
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
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    Fixture {
        admin: HostedCaller::enrolled(scope.team_id, ADMIN),
        client: HostedCaller::enrolled(scope.team_id, CLIENT),
        scope,
        scopes,
    }
}

fn input(scope: &HostedScope) -> ProofSetInput {
    ProofSetInput {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_name: "objects/proof.ocp".to_owned(),
        proof_bytes: PROOF.to_vec(),
        objects: Vec::new(),
        evaluation_time_ms: None,
        object_roots: Vec::new(),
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

fn retain(
    worker: &mut LifecycleWorker<TestStore>,
    fixture: &Fixture,
    id: &str,
    input: &ProofSetInput,
) -> HostOutcome<pqvcs_server_core::hosted_archive::ArchiveReceipt> {
    worker
        .retain_proof_set(
            fixture.client,
            &request(id),
            input,
            NOW,
            &fixture.scopes,
            &expected(input),
        )
        .unwrap()
}

#[test]
fn closure_inventory_reread_and_lost_acknowledgement_retry() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    let first = retain(&mut worker, &fixture, "archive-1", &input);
    let HostOutcome::Accepted(receipt) = first else {
        panic!("expected acceptance: {first:?}")
    };
    let counts = worker.store_mut().archive.counts();
    assert_eq!(
        (
            counts.stage,
            counts.sync_staged,
            counts.read_staged,
            counts.publish,
            counts.sync_parent,
            counts.read_published
        ),
        (1, 1, 1, 1, 1, 1)
    );

    // A lost acknowledgement is resolved from the durable completed request; it
    // does not stage or publish a second copy.
    let retry = retain(&mut worker, &fixture, "archive-1", &input);
    assert!(matches!(retry, HostOutcome::InertRetry(ref again) if *again == receipt));
    assert_eq!(worker.store_mut().archive.counts().stage, 1);

    let export = worker
        .create_export(
            fixture.client,
            &request("export-1"),
            &fixture.scope,
            &[receipt.proof_id],
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(artifact) = export else {
        panic!("expected export: {export:?}")
    };
    assert_eq!(artifact.receipt.proof_ids, vec![receipt.proof_id]);
    let download = worker
        .download_export(
            fixture.client,
            &fixture.scope,
            &request("export-1"),
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(download, HostOutcome::InertRetry(bytes) if bytes == artifact));
    let export_retry = worker
        .create_export(
            fixture.client,
            &request("export-1"),
            &fixture.scope,
            &[receipt.proof_id],
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(export_retry, HostOutcome::InertRetry(again) if again == artifact));
}

#[test]
fn foreign_copy_unsafe_name_and_inventory_mismatch_have_no_effects() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut beta_input = input.clone();
    beta_input.scope = proof_scope([2; 16]);
    // Enroll beta so this is specifically a foreign-proof denial, not an unknown scope.
    let mut fixture = fixture;
    assert!(matches!(
        fixture
            .scopes
            .enroll(
                &request("beta-enroll"),
                enrollment(&beta_input.scope),
                vec![(
                    CLIENT,
                    BTreeSet::from([
                        HostedGrant::EvidenceWriter,
                        HostedGrant::EvidenceReader,
                        HostedGrant::Exporter
                    ])
                )]
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    let mut worker = worker();
    let foreign = worker
        .retain_proof_set(
            fixture.client,
            &request("foreign"),
            &beta_input,
            NOW,
            &fixture.scopes,
            &expected(&beta_input),
        )
        .unwrap();
    assert!(matches!(foreign, HostOutcome::DenyScope));
    assert_eq!(worker.store_mut().archive.counts().stage, 0);

    let mut unsafe_input = input.clone();
    unsafe_input.proof_name = "../proof.ocp".to_owned();
    assert!(worker
        .retain_proof_set(
            fixture.client,
            &request("unsafe"),
            &unsafe_input,
            NOW,
            &fixture.scopes,
            &expected(&input)
        )
        .is_err());

    let mut omitted = expected(&input);
    omitted.objects.pop();
    assert!(worker
        .retain_proof_set(
            fixture.client,
            &request("omitted"),
            &input,
            NOW,
            &fixture.scopes,
            &omitted
        )
        .is_err());
    let mut extra = expected(&input);
    let mut row = extra.objects[0].clone();
    row.name = "objects/extra.bin".to_owned();
    row.kind = ArchiveObjectKind::Dependency;
    row.object_id = sha384(b"extra");
    extra.objects.push(row);
    assert!(worker
        .retain_proof_set(
            fixture.client,
            &request("extra"),
            &input,
            NOW,
            &fixture.scopes,
            &extra
        )
        .is_err());
    assert_eq!(worker.store_mut().archive.counts().stage, 0);
}

#[test]
fn interrupted_stage_and_post_publish_recovery_do_not_duplicate() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    worker
        .store_mut()
        .archive
        .inject_failure(SimArchiveOperation::Stage, StorageFailure::Timeout);
    let failed = retain(&mut worker, &fixture, "interrupted", &input);
    assert!(matches!(failed, HostOutcome::Unavailable));
    worker
        .store_mut()
        .archive
        .clear_failure(SimArchiveOperation::Stage);
    let recovered = retain(&mut worker, &fixture, "interrupted", &input);
    assert!(matches!(recovered, HostOutcome::Accepted(_)));
    assert_eq!(worker.store_mut().archive.counts().publish, 1);

    let mut second_input = input.clone();
    second_input.proof_name = "objects/proof-copy.ocp".to_owned();
    // Same proof subject cannot be independently archived, so use the same request
    // recovery path for post-publication uncertainty.
    let mut worker2 = LifecycleWorker::new(TestStore::default());
    worker2
        .store_mut()
        .archive
        .inject_failure(SimArchiveOperation::SyncParent, StorageFailure::Corrupted);
    let indeterminate = retain(&mut worker2, &fixture, "parent-sync", &input);
    assert!(matches!(indeterminate, HostOutcome::Indeterminate));
    worker2
        .store_mut()
        .archive
        .clear_failure(SimArchiveOperation::SyncParent);
    let reconciled = retain(&mut worker2, &fixture, "parent-sync", &input);
    assert!(matches!(reconciled, HostOutcome::Accepted(_)));
    assert_eq!(worker2.store_mut().archive.counts().publish, 1);
}

#[test]
fn quota_commit_race_retries_through_cas() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    worker.store_mut().fail_commit_once = true;
    let outcome = retain(&mut worker, &fixture, "quota-race", &input);
    assert!(matches!(
        outcome,
        HostOutcome::Accepted(_) | HostOutcome::InertRetry(_)
    ));
    assert!(worker.store_mut().archive.counts().publish <= 2);
}

#[test]
fn revoked_job_cannot_download_or_recreate_export() {
    let mut fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    let HostOutcome::Accepted(receipt) = retain(&mut worker, &fixture, "archive", &input) else {
        panic!("archive failed")
    };
    let export = worker
        .create_export(
            fixture.client,
            &request("export"),
            &fixture.scope,
            &[receipt.proof_id],
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(export, HostOutcome::Accepted(_)));
    assert!(matches!(
        fixture
            .scopes
            .revoke_grant(
                fixture.admin,
                &fixture.scope,
                &request("revoke"),
                CLIENT,
                HostedGrant::Exporter
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    let denied = worker
        .download_export(
            fixture.client,
            &fixture.scope,
            &request("export"),
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(denied, HostOutcome::DenyScope));
    let recreate = worker
        .create_export(
            fixture.client,
            &request("export"),
            &fixture.scope,
            &[receipt.proof_id],
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(recreate, HostOutcome::DenyScope));
}

#[test]
fn repeated_cancellation_delayed_deletion_and_no_resurrection() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    let HostOutcome::Accepted(receipt) = retain(&mut worker, &fixture, "archive", &input) else {
        panic!("archive failed")
    };

    let first = worker
        .cancel_exports(
            fixture.admin,
            &request("cancel-1"),
            &fixture.scope,
            NOW,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = first else {
        panic!("cancel failed: {first:?}")
    };
    let repeated = worker
        .cancel_exports(
            fixture.admin,
            &request("cancel-2"),
            &fixture.scope,
            NOW + 1,
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(repeated, HostOutcome::InertRetry(again) if again == cancel));

    // Deletion before expiry is forbidden: expiry itself is the last visible instant.
    let expiry = receipt.expires_at_ms;
    let early = worker
        .run_purge(&request("purge-early"), &fixture.scope, expiry)
        .unwrap();
    assert!(
        matches!(early, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty())
    );
    assert!(worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let deleted = worker
        .run_purge(&request("purge-late"), &fixture.scope, expiry + 1)
        .unwrap();
    assert!(
        matches!(deleted, HostOutcome::Accepted(ref report) if report.purged_proof_ids == vec![receipt.proof_id])
    );
    assert!(!worker
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    // Restart from the persisted snapshot. The deletion marker remains authoritative;
    // neither the original archive retry nor a new copy can resurrect expired bytes.
    let restarted_store = worker.store_mut().clone();
    let mut restarted = LifecycleWorker::new(restarted_store);
    let retry = restarted
        .retain_proof_set(
            fixture.client,
            &request("archive"),
            &input,
            expiry + 2,
            &fixture.scopes,
            &expected(&input),
        )
        .unwrap();
    assert!(
        matches!(retry, HostOutcome::InertRetry(_))
            || matches!(retry, HostOutcome::RetentionExpired)
    );
    let new_copy = restarted
        .retain_proof_set(
            fixture.client,
            &request("archive-new"),
            &input,
            expiry + 2,
            &fixture.scopes,
            &expected(&input),
        )
        .unwrap();
    assert!(matches!(
        new_copy,
        HostOutcome::RetentionExpired | HostOutcome::DenyScope
    ));
    assert!(!restarted
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));
}

#[test]
fn snapshot_roundtrip_is_authoritative_across_worker_restart() {
    let fixture = fixture();
    let input = input(&fixture.scope);
    let mut worker = worker();
    assert!(matches!(
        retain(&mut worker, &fixture, "archive", &input),
        HostOutcome::Accepted(_)
    ));
    let snapshot = worker.store_mut().state.clone().unwrap();
    let clone = TestStore {
        state: Some(snapshot),
        ..TestStore::default()
    };
    let mut restarted = LifecycleWorker::new(clone);
    // The archive object store is empty in this reconstructed clone, but exact
    // completed-request resolution must not need to redo any object storage work.
    let retry = retain(&mut restarted, &fixture, "archive", &input);
    assert!(matches!(retry, HostOutcome::InertRetry(_)));
    assert_eq!(restarted.store_mut().archive.counts().stage, 0);
}

#[test]
fn authenticated_transport_executes_archive_worker() {
    use pqvcs_hosted_net::{
        AuthenticatedClient, CancellationToken, Deadline, HostedRequest, HostedTransport,
        PeerCredential, ServiceConfig, ServiceListener,
    };
    use pqvcs_hosted_service::{encode_archive_payload, LifecycleTransportHandler};
    use std::time::Duration;

    let fixture = fixture();
    let input = input(&fixture.scope);
    let payload = encode_archive_payload(&input, &expected(&input)).unwrap();
    let worker = LifecycleWorker::new(TestStore::default());
    let mut callers = BTreeMap::new();
    callers.insert("client".to_owned(), fixture.client);
    let mut handler = LifecycleTransportHandler::new(worker, fixture.scopes, callers);
    handler.register_scope(fixture.scope.clone()).unwrap();
    let peer = PeerCredential::client("client", b"test-peer-secret-32-bytes-long!!!!".to_vec());
    let service = ServiceListener::bind(ServiceConfig::loopback(peer.clone()), handler).unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let target = String::from_utf8(fixture.scope.target.clone()).unwrap();
    let net_scope = pqvcs_hosted_net::HostedScope::new(
        fixture.scope.team_id,
        fixture.scope.repository.repository_id,
        fixture.scope.authority_journal_id,
        fixture.scope.target_log_id,
        target,
    )
    .unwrap();
    let request = HostedRequest {
        scope: net_scope,
        operation: "archive".to_owned(),
        request_id: b"transport-archive".to_vec(),
        expected_revision: 0,
        payload,
    };
    let response = AuthenticatedClient::new(addr, peer)
        .exchange(
            request,
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(response.outcome, "host-accepted");
    assert!(!response.result.is_empty());
    thread.join().unwrap().unwrap();
}
