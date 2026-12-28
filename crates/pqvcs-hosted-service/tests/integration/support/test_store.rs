use std::collections::BTreeMap;
use std::sync::LazyLock;

use pqvcs_hosted_service::{ExpectedArchiveInventory, LifecycleWorker};
use pqvcs_hosted_store::transaction::ImmutableWriteReceipt;
use pqvcs_hosted_store::{
    HostedStateStore, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
};
use pqvcs_hosted_store_test_support::{InMemoryHostedStateStore, PendingKey, PendingRecord};
use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::{FenceToken, StoragePath};
use pqvcs_server_hosted_runtime::hosted_archive::{
    preview_proof_set, HostedArchiveStore, ProofSetInput,
};
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs_change::change_proof::{decode, sha384, RecordKind};
use pqvcs_server_sim::SimArchiveStore;
use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};

pub(crate) fn produced() -> &'static super::real_proof::ProducedProof {
    static PROOF: LazyLock<super::real_proof::ProducedProof> =
        LazyLock::new(super::real_proof::produce_real_proof);
    &PROOF
}

pub(crate) const ADMIN: [u8; 16] = [10; 16];
pub(crate) const CLIENT: [u8; 16] = [11; 16];

#[derive(Debug, Default)]
pub(crate) struct TestStore {
    pub(crate) archive: SimArchiveStore,
    pub(crate) state_store: InMemoryHostedStateStore,
    pub(crate) fail_delete_after_apply_once: bool,
}

impl Clone for TestStore {
    fn clone(&self) -> Self {
        Self {
            archive: self.archive.clone(),
            state_store: self.state_store.deep_clone(),
            fail_delete_after_apply_once: self.fail_delete_after_apply_once,
        }
    }
}

impl TestStore {
    fn state_subject(subject: &[u8]) -> &[u8] {
        if subject == pqvcs_hosted_service::ARCHIVE_TIME_SUBJECT {
            pqvcs_hosted_service::ARCHIVE_TIME_SUBJECT
        } else {
            pqvcs_hosted_service::ARCHIVE_STATE_SUBJECT
        }
    }

    pub(crate) fn state(&self) -> Option<StateSnapshot> {
        self.state_store
            .state(pqvcs_hosted_service::ARCHIVE_STATE_SUBJECT)
    }

    pub(crate) fn set_state(&self, snapshot: Option<StateSnapshot>) {
        self.state_store
            .set_state(pqvcs_hosted_service::ARCHIVE_STATE_SUBJECT, snapshot);
    }

    pub(crate) fn pending(&self) -> BTreeMap<PendingKey, PendingRecord> {
        self.state_store.pending_entries()
    }

    pub(crate) fn set_pending(&self, pending: BTreeMap<PendingKey, PendingRecord>) {
        self.state_store.set_pending_entries(pending);
    }

    pub(crate) fn fail_commit_once(&self) {
        self.state_store.fail_next_commit_generation_mismatch();
    }

    pub(crate) fn fail_complete_once(&self) {
        self.state_store
            .fail_next_complete_pending(StorageFailure::Timeout);
    }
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

    fn publish_export_no_replace(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.archive
            .publish_export_no_replace(scope, export_digest, bytes)
    }

    fn read_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.archive.read_export_package(scope, export_digest)
    }

    fn delete_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.archive.delete_export_package(scope, export_digest)
    }
}

impl HostedStateStore for TestStore {
    fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        self.state_store.load(Self::state_subject(subject))
    }

    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        self.state_store.commit(
            Self::state_subject(subject),
            expected_revision,
            expected_fence,
            next_fence,
            state,
            audit,
            outbox,
        )
    }

    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        self.state_store.load_journal(Self::state_subject(subject))
    }

    fn load_journal_from(
        &mut self,
        subject: &[u8],
        min_sequence: u64,
    ) -> Result<Option<JournalSnapshot>, StorageFailure> {
        self.state_store
            .load_journal_from(Self::state_subject(subject), min_sequence)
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
        self.state_store.append_journal(
            Self::state_subject(subject),
            expected_revision,
            expected_fence,
            next_fence,
            head,
            event,
            audit,
            outbox,
        )
    }

    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        subject: &[u8],
        request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        self.state_store
            .reserve_pending(operation, request_id, subject, request_digest)
    }

    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        request_digest: [u8; 48],
        result: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        self.state_store.complete_pending(
            operation,
            request_id,
            request_digest,
            result,
            audit,
            outbox,
        )
    }

    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        self.state_store.resolve(operation, request_id)
    }
}

pub(crate) fn stub_write_no_replace(
    _path: &StoragePath,
    bytes: &[u8],
) -> Result<ImmutableWriteReceipt, StorageFailure> {
    Ok(ImmutableWriteReceipt {
        digest: sha384(bytes),
        generation: 1,
        fence: FenceToken::new(1),
        existed: false,
    })
}

pub(crate) fn stub_delete_no_replace(
    _path: &StoragePath,
    _generation: u64,
    _fence: FenceToken,
) -> Result<(), StorageFailure> {
    Ok(())
}

pub(crate) fn proof_scope(team: [u8; 16]) -> HostedScope {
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

pub(crate) fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

pub(crate) struct Fixture {
    pub(crate) scopes: HostedScopeService,
    pub(crate) scope: HostedScope,
    pub(crate) admin: HostedCaller,
    pub(crate) client: HostedCaller,
}

pub(crate) fn input(scope: &HostedScope) -> ProofSetInput {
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

pub(crate) fn expected(input: &ProofSetInput) -> ExpectedArchiveInventory {
    let preview = preview_proof_set(input).unwrap();
    ExpectedArchiveInventory {
        objects: preview.items,
        aggregate_bytes: preview.aggregate_bytes,
    }
}

pub(crate) fn worker() -> LifecycleWorker<TestStore> {
    LifecycleWorker::new(TestStore::default())
}
