use std::collections::BTreeMap;
use std::sync::LazyLock;

use pqvcs_hosted_service::{ExpectedArchiveInventory, LifecycleWorker};
use pqvcs_hosted_store::transaction::ImmutableWriteReceipt;
use pqvcs_hosted_store::{
    HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
};
use pqvcs_server_core::change_proof::{decode, sha384, RecordKind};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::hosted_archive::{preview_proof_set, HostedArchiveStore, ProofSetInput};
use pqvcs_server_core::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};
use pqvcs_server_core::hosted_scope::{HostedCaller, HostedRequestId, HostedScopeService};
use pqvcs_server_core::storage::{FenceToken, StoragePath};
use pqvcs_server_sim::SimArchiveStore;

#[allow(dead_code)]
pub(crate) fn produced() -> &'static super::real_proof::ProducedProof {
    static PROOF: LazyLock<super::real_proof::ProducedProof> =
        LazyLock::new(super::real_proof::produce_real_proof);
    &PROOF
}

#[allow(dead_code)]
pub(crate) const ADMIN: [u8; 16] = [10; 16];
#[allow(dead_code)]
pub(crate) const CLIENT: [u8; 16] = [11; 16];

#[allow(dead_code)]
pub(crate) type PendingKey = (Vec<u8>, Vec<u8>);
#[allow(dead_code)]
pub(crate) type PendingValue = (Vec<u8>, [u8; 48], Option<Vec<u8>>);

#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub(crate) struct TestStore {
    pub(crate) archive: SimArchiveStore,
    pub(crate) state: Option<StateSnapshot>,
    pub(crate) time_state: Option<StateSnapshot>,
    pub(crate) journal: BTreeMap<Vec<u8>, Vec<JournalEntry>>,
    pub(crate) pending: BTreeMap<PendingKey, PendingValue>,
    pub(crate) fail_commit_once: bool,
    pub(crate) fail_delete_after_apply_once: bool,
    pub(crate) fail_complete_once: bool,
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
        if self.fail_complete_once {
            self.fail_complete_once = false;
            return Err(StorageFailure::Timeout);
        }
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

#[allow(dead_code)]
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

#[allow(dead_code)]
pub(crate) fn stub_delete_no_replace(
    _path: &StoragePath,
    _generation: u64,
    _fence: FenceToken,
) -> Result<(), StorageFailure> {
    Ok(())
}

#[allow(dead_code)]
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

#[allow(dead_code)]
pub(crate) fn request(text: &str) -> HostedRequestId {
    HostedRequestId::new(text.as_bytes().to_vec()).unwrap()
}

#[allow(dead_code)]
pub(crate) struct Fixture {
    pub(crate) scopes: HostedScopeService,
    pub(crate) scope: HostedScope,
    pub(crate) admin: HostedCaller,
    pub(crate) client: HostedCaller,
}

#[allow(dead_code)]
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

#[allow(dead_code)]
pub(crate) fn expected(input: &ProofSetInput) -> ExpectedArchiveInventory {
    let preview = preview_proof_set(input).unwrap();
    ExpectedArchiveInventory {
        objects: preview.items,
        aggregate_bytes: preview.aggregate_bytes,
    }
}

#[allow(dead_code)]
pub(crate) fn worker() -> LifecycleWorker<TestStore> {
    LifecycleWorker::new(TestStore::default())
}
