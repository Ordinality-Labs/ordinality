use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_proofs_witness::witness_quorum::WitnessQuorumReport;
use pqvcs_wire::hosted_enrollment::HostedScope;

use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_foundation::storage::{FenceToken, StorageObjectMetadata};
use pqvcs_server_proofs_witness::hosted_witness::{
    HostedWitnessCompletion, HostedWitnessCoordinator, HostedWitnessError, HostedWitnessOutcome,
    HostedWitnessPaths, HostedWitnessReceipt, HostedWitnessReconciliation, HostedWitnessRequest,
    RequestRecord, State, WitnessChainLink, WitnessPolicyPin, WitnessPublicationPin,
    WitnessRosterPin, STATUS_COMPLETE,
};
use pqvcs_server_proofs_witness::witness_quorum::WitnessQuorumResponse;
use pqvcs_wire::hosted_enrollment::HostedRepositoryIdentity;

#[derive(Default)]
struct MemoryStorage {
    objects: BTreeMap<Vec<u8>, (Vec<u8>, StorageObjectMetadata)>,
    next_gen: u64,
    fail_create_once: Option<StorageFailure>,
    fail_sync_dir_once: Option<(Vec<u8>, StorageFailure)>,
    synced_dirs: Vec<Vec<u8>>,
}

impl MemoryStorage {
    fn bytes(&self, path: &StoragePath) -> Option<&[u8]> {
        self.objects
            .get(&path.as_bytes())
            .map(|(bytes, _)| bytes.as_slice())
    }

    fn insert_raw(&mut self, path: &StoragePath, bytes: Vec<u8>) {
        self.next_gen = self.next_gen.saturating_add(1);
        self.objects.insert(
            path.as_bytes(),
            (
                bytes,
                StorageObjectMetadata {
                    generation: self.next_gen,
                    fence: FenceToken::new(self.next_gen),
                },
            ),
        );
    }
}

impl StorageFs for MemoryStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let Some((bytes, _)) = self.objects.get(&path.as_bytes()) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).map_err(|_| StorageFailure::BoundsExceeded)?;
        if start >= bytes.len() {
            return Ok(0);
        }
        let slice = &bytes[start..];
        let count = slice.len().min(buf.len());
        buf[..count].copy_from_slice(&slice[..count]);
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.objects
            .get(&path.as_bytes())
            .map(|(_, meta)| *meta)
            .ok_or(StorageFailure::NotFound)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if let Some(err) = self.fail_create_once.take() {
            return Err(err);
        }
        let key = path.as_bytes();
        if self.objects.contains_key(&key) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.next_gen = self.next_gen.saturating_add(1);
        self.objects.insert(
            key,
            (
                bytes.to_vec(),
                StorageObjectMetadata {
                    generation: self.next_gen,
                    fence: FenceToken::new(self.next_gen),
                },
            ),
        );
        Ok(())
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        let key = path.as_bytes();
        match mode {
            PublishMode::NoReplace => {
                if self.objects.contains_key(&key) {
                    return Err(StorageFailure::AlreadyExists);
                }
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let (_, meta) = self.objects.get(&key).ok_or(StorageFailure::NotFound)?;
                if meta.generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: meta.generation,
                    });
                }
                if meta.fence != fence {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: meta.fence.get(),
                    });
                }
            }
        }
        self.next_gen = self.next_gen.saturating_add(1);
        let meta = StorageObjectMetadata {
            generation: self.next_gen,
            fence: FenceToken::new(self.next_gen),
        };
        self.objects.insert(key, (bytes.to_vec(), meta));
        Ok(PublishReceipt {
            generation: meta.generation,
            fence: meta.fence,
        })
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        let key = path.as_bytes();
        if let Some((target, err)) = self.fail_sync_dir_once.take() {
            if key == target {
                return Err(err);
            }
            self.fail_sync_dir_once = Some((target, err));
        }
        self.synced_dirs.push(key);
        Ok(())
    }
}

fn paths() -> HostedWitnessPaths {
    HostedWitnessPaths::new(
        StoragePath::parse(b"witness/state").expect("state path"),
        StoragePath::parse(b"witness/requests").expect("requests path"),
        StoragePath::parse(b"witness/receipts").expect("receipts path"),
    )
    .expect("paths")
}

fn scope() -> HostedScope {
    let repo = HostedRepositoryIdentity::new([0x11; 16], 1, b"sha-384".to_vec(), b"v1".to_vec())
        .expect("repo");
    HostedScope::new([0x22; 16], repo, [0x33; 16], [0x44; 16], b"main".to_vec()).expect("scope")
}

fn policy() -> WitnessPolicyPin {
    WitnessPolicyPin {
        policy_id: [0x55; 48],
        digest: [0x66; 48],
        epoch: 0,
        version: 1,
    }
}

fn roster() -> WitnessRosterPin {
    WitnessRosterPin {
        digest: [0x77; 48],
        epoch: 0,
        q: 3,
        f: 1,
        operators: [[1; 16], [2; 16], [3; 16], [4; 16]].into_iter().collect(),
    }
}

fn sample_request(id: &[u8], tree_size: u64, root_byte: u8) -> HostedWitnessRequest {
    HostedWitnessRequest {
        request_id: id.to_vec(),
        policy: policy(),
        roster: roster(),
        publication: WitnessPublicationPin {
            origin: b"example.com/log".to_vec(),
            tree_size,
            tree_root: vec![root_byte; 32],
            strict_heads: Vec::new(),
        },
    }
}

fn coordinator<'a>(
    storage: &'a mut MemoryStorage,
) -> HostedWitnessCoordinator<'a, &'a mut MemoryStorage> {
    HostedWitnessCoordinator::new(storage, paths(), scope(), policy(), roster())
        .expect("coordinator")
}

fn sample_report(
    request: &HostedWitnessRequest,
    operators: BTreeSet<[u8; 16]>,
) -> WitnessQuorumReport {
    WitnessQuorumReport {
        tree_size: request.publication.tree_size,
        tree_root: request.publication.tree_root.clone(),
        required_operators: roster().q,
        operators,
        strict_heads: Vec::new(),
        response: WitnessQuorumResponse {
            signed_note: b"signed-note".to_vec(),
            strict_items: Vec::new(),
        },
        state_receipt: PublishReceipt {
            generation: 1,
            fence: FenceToken::new(1),
        },
    }
}

fn completed_record_and_link(
    storage: &mut MemoryStorage,
    previous_size: u64,
    root_byte: u8,
) -> (RequestRecord, WitnessChainLink) {
    let prev_req = sample_request(b"prev", previous_size, root_byte);
    let prev_digest = prev_req.digest().expect("prev digest");
    let prev_bytes = prev_req.encode_vec().expect("prev bytes");
    let prev_ops: BTreeSet<[u8; 16]> = [[1; 16], [2; 16], [3; 16]].into_iter().collect();
    let receipt = HostedWitnessReceipt {
        request_digest: prev_digest,
        policy: prev_req.policy.clone(),
        roster: prev_req.roster.clone(),
        publication: prev_req.publication.clone(),
        operators: prev_ops.clone(),
        signed_note: b"signed-note".to_vec(),
        strict_items: Vec::new(),
        chain_link_evidence: Vec::new(),
        receipt_digest: [0u8; 48],
    }
    .seal()
    .expect("seal receipt");
    let receipt_bytes = receipt.encode_vec().expect("receipt bytes");
    let receipt_path = paths().receipt_path(prev_digest).expect("receipt path");
    storage.insert_raw(&receipt_path, receipt_bytes.clone());
    let record = RequestRecord {
        request_id: prev_req.request_id.clone(),
        input_digest: prev_digest,
        request_bytes: prev_bytes,
        subject_digest: prev_req.publication.subject_digest().expect("subject"),
        tree_size: prev_req.publication.tree_size,
        tree_root: prev_req.publication.tree_root.clone(),
        status: STATUS_COMPLETE,
        receipt_digest: Some(receipt.receipt_digest),
    };
    let link = WitnessChainLink {
        previous_tree_size: prev_req.publication.tree_size,
        previous_tree_root: prev_req.publication.tree_root.clone(),
        previous_operators: prev_ops,
        evidence: receipt_bytes,
    };
    (record, link)
}

#[test]
fn qodo4_retry_open_request_repairs_missing_request_object_after_put_failure() {
    let mut storage = MemoryStorage::default();
    let request = sample_request(b"req-missing", 1, 0xaa);
    let digest = request.digest().expect("digest");
    let request_bytes = request.encode_vec().expect("request bytes");
    let request_path = paths().request_path(digest).expect("request path");

    storage.fail_create_once = Some(StorageFailure::Timeout);
    let err = coordinator(&mut storage)
        .open_request(&request)
        .expect_err("first open_request fails writing immutable request object");
    assert_eq!(err, HostedWitnessError::Storage(StorageFailure::Timeout));
    assert!(storage.bytes(&request_path).is_none());

    assert_eq!(
        coordinator(&mut storage)
            .reconcile(&request.request_id)
            .expect("reconcile pending"),
        HostedWitnessReconciliation::Pending {
            receipt_present: false
        }
    );

    let retry = coordinator(&mut storage)
        .open_request(&request)
        .expect("retry open_request repairs missing request object");
    assert_eq!(
        retry,
        HostedWitnessOutcome::InertPending {
            request_digest: digest
        }
    );
    assert_eq!(storage.bytes(&request_path), Some(request_bytes.as_slice()));
    assert!(storage.synced_dirs.contains(&b"witness/requests".to_vec()));
}

#[test]
fn qodo4_retry_open_request_syncs_unsynced_request_object_after_sync_failure() {
    let mut storage = MemoryStorage::default();
    let request = sample_request(b"req-unsynced", 1, 0xab);
    let digest = request.digest().expect("digest");
    let request_bytes = request.encode_vec().expect("request bytes");
    let request_path = paths().request_path(digest).expect("request path");

    storage.fail_sync_dir_once = Some((b"witness/requests".to_vec(), StorageFailure::Timeout));
    let err = coordinator(&mut storage)
        .open_request(&request)
        .expect_err("first open_request fails syncing requests dir");
    assert_eq!(err, HostedWitnessError::Storage(StorageFailure::Timeout));
    assert_eq!(storage.bytes(&request_path), Some(request_bytes.as_slice()));
    assert!(!storage.synced_dirs.contains(&b"witness/requests".to_vec()));

    let retry = coordinator(&mut storage)
        .open_request(&request)
        .expect("retry open_request re-syncs requests dir");
    assert_eq!(
        retry,
        HostedWitnessOutcome::InertPending {
            request_digest: digest
        }
    );
    assert!(storage.synced_dirs.contains(&b"witness/requests".to_vec()));
}

#[test]
fn qodo4_retry_open_request_rejects_corrupted_request_object() {
    let mut storage = MemoryStorage::default();
    let request = sample_request(b"req-corrupt", 1, 0xac);
    let digest = request.digest().expect("digest");
    let request_path = paths().request_path(digest).expect("request path");

    storage.fail_create_once = Some(StorageFailure::Timeout);
    let _ = coordinator(&mut storage)
        .open_request(&request)
        .expect_err("first open_request fails writing request object");
    storage.insert_raw(&request_path, b"corrupted-bytes".to_vec());

    let err = coordinator(&mut storage)
        .open_request(&request)
        .expect_err("retry must reject mismatched request object");
    assert_eq!(err, HostedWitnessError::ForkHaltEvidence);
}

#[test]
fn qodo4_reconcile_detects_corrupted_request_object() {
    let mut storage = MemoryStorage::default();
    let request = sample_request(b"req-reconcile-corrupt", 1, 0xad);
    let digest = request.digest().expect("digest");
    let request_path = paths().request_path(digest).expect("request path");

    storage.fail_create_once = Some(StorageFailure::Timeout);
    let _ = coordinator(&mut storage)
        .open_request(&request)
        .expect_err("first open_request fails writing request object");
    storage.insert_raw(&request_path, b"corrupted-bytes".to_vec());

    assert_eq!(
        coordinator(&mut storage)
            .reconcile(&request.request_id)
            .expect("reconcile detects corruption"),
        HostedWitnessReconciliation::Conflicting("requestBytes")
    );
}

#[test]
fn qodo4_ensure_request_object_repairs_missing_without_extra_sync_when_present() {
    let mut storage = MemoryStorage::default();
    let request = sample_request(b"req-ensure", 1, 0xae);
    let digest = request.digest().expect("digest");
    let request_bytes = request.encode_vec().expect("request bytes");
    let request_path = paths().request_path(digest).expect("request path");

    coordinator(&mut storage)
        .ensure_request_object(digest, &request_bytes)
        .expect("repairs missing request object");
    assert_eq!(storage.bytes(&request_path), Some(request_bytes.as_slice()));
    assert_eq!(storage.synced_dirs, vec![b"witness/requests".to_vec()]);

    storage.synced_dirs.clear();
    coordinator(&mut storage)
        .ensure_request_object(digest, &request_bytes)
        .expect("matching request object succeeds without re-sync");
    assert!(storage.synced_dirs.is_empty());

    storage.insert_raw(&request_path, b"corrupted".to_vec());
    assert_eq!(
        coordinator(&mut storage)
            .ensure_request_object(digest, &request_bytes)
            .expect_err("mismatched request object must fail closed"),
        HostedWitnessError::ForkHaltEvidence
    );
}

#[test]
fn qodo6_validate_chain_links_rejects_equal_tree_size() {
    let mut storage = MemoryStorage::default();
    let (record, link) = completed_record_and_link(&mut storage, 4, 0xbb);
    let mut state = State::initial(scope());
    state.requests.push(record);
    let current = sample_request(b"curr-equal", 4, 0xbc);
    let report = sample_report(&current, [[2; 16], [3; 16], [4; 16]].into_iter().collect());
    let completion = HostedWitnessCompletion {
        request: &current,
        report: &report,
        chain_links: &[link],
    };
    let err = coordinator(&mut storage)
        .validate_chain_links(&state, &completion)
        .expect_err("equal tree_size link must be rejected");
    assert_eq!(err, HostedWitnessError::ChainInsufficient("previousHead"));
}

#[test]
fn qodo6_validate_chain_links_rejects_later_tree_size() {
    let mut storage = MemoryStorage::default();
    let (record, link) = completed_record_and_link(&mut storage, 5, 0xbd);
    let mut state = State::initial(scope());
    state.requests.push(record);
    let current = sample_request(b"curr-earlier", 4, 0xbe);
    let report = sample_report(&current, [[2; 16], [3; 16], [4; 16]].into_iter().collect());
    let completion = HostedWitnessCompletion {
        request: &current,
        report: &report,
        chain_links: &[link],
    };
    let err = coordinator(&mut storage)
        .validate_chain_links(&state, &completion)
        .expect_err("later tree_size link must be rejected");
    assert_eq!(err, HostedWitnessError::ChainInsufficient("previousHead"));
}

#[test]
fn qodo6_validate_chain_links_accepts_strictly_earlier_tree_size() {
    let mut storage = MemoryStorage::default();
    let (record, link) = completed_record_and_link(&mut storage, 3, 0xbf);
    let mut state = State::initial(scope());
    state.requests.push(record);
    let current = sample_request(b"curr-later", 4, 0xc0);
    let report = sample_report(&current, [[2; 16], [3; 16], [4; 16]].into_iter().collect());
    let completion = HostedWitnessCompletion {
        request: &current,
        report: &report,
        chain_links: &[link],
    };
    coordinator(&mut storage)
        .validate_chain_links(&state, &completion)
        .expect("strictly earlier tree_size link must succeed");
}
